import type { Incident, IncidentSignal, Prisma } from "@prisma/client";
import { windowMs } from "./business-health";
import { continuous, trafficRecovered } from "./incident-workflow";
import { record, team } from "./incident-notifications";

type Tx=Prisma.TransactionClient;
type Traffic=Map<string,{known:number;failures:number}[]>;
type Watched=Incident & {signals:IncidentSignal[]};

export async function recovery(tx:Tx,item:Watched,at:Date,traffic:Traffic) {
  const range={gt:new Date(+at-2*windowMs),lte:at};
  if (!item.endedAt || !item.watchAt || item.watchAt>range.gt || !item.signals.length)
    return {ok:false,message:"等待修复后满 10 分钟"};
  const recurrence=await tx.incidentSignal.findFirst({where:{
    incidentId:{not:item.id},incident:{businessId:item.businessId},
    fingerprint:{in:item.signals.map(s=>s.fingerprint)},OR:[{endedAt:null},{endedAt:{gt:range.gt}}],
  },select:{id:true}});
  if (recurrence) return {ok:false,message:"近 10 分钟出现同类异常，需重新验证"};
  const evidence:string[]=[];
  if (item.signals.some(s=>s.kind==="traffic")) {
    const windows=traffic.get(item.businessId);
    if (!windows || !trafficRecovered(windows)) return {ok:false,message:"5xx 仍异常或任一窗口已知状态少于 50 次"};
    evidence.push("两窗 5xx / 已知状态 "+windows.slice(0,2).reverse().map(w=>w.failures+"/"+w.known).join(" → "));
  }
  for(const signal of item.signals.filter(s=>s.kind==="observation")){
    const source=await tx.observationRisk.findUnique({where:{id:signal.sourceId}});
    if(!source)return {ok:false,message:"缺少原始流量线索"};
    const {agentId,kind,subject}=source;
    if(await tx.observationRisk.count({where:{agentId,kind,subject,lastAt:range,status:{in:["open","confirmed"]}}}))
      return {ok:false,message:"同一对象仍有待核实或已确认异常"};
    if(kind==="baseline"){
      const recent=await tx.baselineSample.findMany({where:{objectId:subject,at:{gte:item.watchAt,lte:at}},
        select:{decision:true,at:true},orderBy:{at:"desc"},take:2});
      if(recent.length!==2||+at- +recent[0].at>15*60000||+recent[0].at- +recent[1].at!==300000||
        recent.some(s=>!["normal","ready"].includes(s.decision)))
        return {ok:false,message:"等待修复后连续两个完整的正常基线窗口"};
      evidence.push("已获得两个连续的正常基线窗口，需人工复核");
      continue;
    }
    if(kind==="egress"){
      const windows=await tx.flowWindow.findMany({where:{agentId,at:range},orderBy:{at:"asc"},select:{at:true,skipped:true,omitted:true}});
      if(!continuous(windows.map(w=>({at:w.at,ok:w.skipped===0n&&!w.omitted})),+at))
        return {ok:false,message:"会话样本不足或存在采集缺口"};
    }else{
      const visits=await tx.apiVisit.count({where:{agentId,occurredAt:range,identitySeen:true,incomplete:false,httpStatus:{gte:200,lt:300}}});
      if(!visits)return {ok:false,message:"缺少可用的身份访问样本"};
    }
    evidence.push("观察期内采集有数据，未再记录同一对象的异常，需人工复核");
  }
  const external=item.signals.filter(s=>s.kind==="external").length;
  if (external && await tx.incidentActivity.count({where:{incidentId:item.id,action:"externalDismiss"}})!==external)
    return {ok:false,message:"外部告警缺少可自动核验的恢复依据，请管理员回查来源后手动结案"};
  const facts=item.signals.filter(s=>s.kind==="risk");
  if (facts.length) {
    const count=await tx.riskFact.count({where:{id:{in:facts.map(s=>s.sourceId)},status:{in:["fixed","false_positive","accepted","mitigated"]}}});
    if (count!==facts.length) return {ok:false,message:"风险尚无明确处置结论"};
    evidence.push(count+" 项风险已处置");
  }
  const resources=item.signals.filter(s=>s.kind==="host" || s.kind==="service");
  if (resources.length) {
    const bound={businesses:{some:{id:item.businessId}}};
    const alerts=await tx.hostAlert.findMany({where:{id:{in:resources.map(s=>s.sourceId)},resolvedAt:{lte:range.gt},
      OR:[{monitor:{...bound,paused:false}},{agent:{...bound,status:"active"}},{ssh:{...bound,paused:false,lastError:null}}]}});
    if (alerts.length!==resources.length) return {ok:false,message:"资源未恢复满 10 分钟，或监控不可用"};
    for (const a of alerts) {
      const metric=a.metric;
      const points=a.monitorId ? await tx.serviceCheck.findMany({where:{monitorId:a.monitorId,at:range},
        orderBy:{at:"asc"},select:{at:true,ok:true}}) :
        (await tx.hostSample.findMany({where:{agentId:a.agentId,sshId:a.sshId,at:range},
          orderBy:{at:"asc"},select:{at:true,cpu:true,memory:true,disk:true}})).map(row=>{
          const value=metric==="cpu" || metric==="memory" || metric==="disk" ? row[metric] : null;
          return {at:row.at,ok:metric==="stale" || (value!==null && value<a.threshold)};
        });
      if (!continuous(points,+at)) return {ok:false,message:"主机或服务存在异常、缺值或超过 2 分钟的采样中断"};
    }
    evidence.push(resources.length+" 项资源连续正常");
  }
  return {ok:evidence.length>0,message:evidence.join(" · ")||"缺少恢复证据"};
}

export async function advanceWorkflows(tx:Tx,at:Date,traffic:Traffic) {
  const overdue=await tx.incident.findMany({where:{stage:{in:["pending","working"]},dueAt:{lte:at},escalatedAt:null}});
  for (const item of overdue) {
    await tx.incident.update({where:{id:item.id},data:{escalatedAt:at,revision:{increment:1}}});
    const owners=(await team(tx,item.businessId)).filter(m=>m.role==="owner").map(m=>m.username);
    await record(tx,item,"escalate",item.stage==="pending"?"超过 15 分钟未接手":"处置超过 60 分钟",at,"系统",owners);
  }
  const watching=await tx.incident.findMany({where:{stage:"watching"},include:{signals:true}});
  for (const item of watching) {
    const {ok,message}=await recovery(tx,item,at,traffic);
    const changed=ok!==!!item.verifiedAt;
    if (!ok && !changed && message===item.recovery) continue;
    await tx.incident.update({where:{id:item.id},data:{verifiedAt:ok?at:null,recovery:message,
      ...(changed && {revision:{increment:1}})}});
    if (changed) await record(tx,item,ok?"verified":"interrupted",message,at);
  }
}
