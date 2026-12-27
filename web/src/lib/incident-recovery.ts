import {securityDetail} from "./host-security";
import type { Incident, IncidentSignal, Prisma } from "@prisma/client";
import { ATTACK_RULES } from "./risk-review";
import { windowMs } from "./business-health";
import { continuous, trafficRecovered, resolvedStatuses } from "./incident-workflow";
import { record } from "./incident-notifications";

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
  if(item.signals.some(s=>s.kind==="review"))return {ok:false,message:"人工升级的风险需核对证据并手动结案"};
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
  const external=item.signals.filter(s=>(s.kind==="external"||s.kind==="gateway")).length;
  if (external && await tx.incidentActivity.count({where:{incidentId:item.id,action:"externalDismiss"}})!==external)
    return {ok:false,message:"外部告警缺少可自动核验的恢复依据，请管理员回查来源后手动结案"};
  const facts=item.signals.filter(s=>s.kind==="risk");
  if (facts.length) {
    const verdicts=await riskVerdicts(tx,facts);
    if (verdicts.some(v=>!v)) return {ok:false,message:"风险尚无明确处置结论"};
    evidence.push(facts.length+" 项风险已处置");
  }
  const resources=item.signals.filter(s=>s.kind==="host" || s.kind==="service");
  if (resources.length) {
    const bound=item.businessId.startsWith("unassigned:host:")?{}:{businesses:{some:{id:item.businessId}}};
    const alerts=await tx.hostAlert.findMany({where:{id:{in:resources.map(s=>s.sourceId)},resolvedAt:{lte:range.gt},
      OR:[{monitor:{...bound,paused:false}},{agent:{...bound,status:"active"}},{ssh:{...bound,paused:false,lastError:null}}]}});
    if (alerts.length!==resources.length) return {ok:false,message:"资源未恢复满 10 分钟，或监控不可用"};
    for (const a of alerts) {
      const metric=a.metric;
      if(securityDetail(metric,a.value))return {ok:false,message:"主机安全信号消退后仍需核实登录、进程或文件变更，请人工复核结案"};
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

// A decision is only valid for the exact occurrence that opened this signal.
async function riskVerdicts(tx:Tx,signals:IncidentSignal[]){
  const rows=await tx.riskFact.findMany({where:{id:{in:signals.map(s=>s.sourceId)},supersededByFactId:null,
    asset:{inventoryExcluded:false},OR:[{excludedAt:null},{status:"false_positive"}]},
    select:{id:true,reopenCount:true,occurrenceCount:true,status:true,rule:{select:{code:true}}}});
  const attempts=rows.filter(f=>f.status==="observing"&&ATTACK_RULES.includes(f.rule.code));
  const quiet=attempts.length?await tx.auditLog.findMany({where:{targetType:"risk_fact",action:"fact.attackQuiet",
    targetId:{in:attempts.map(f=>f.id)}},select:{targetId:true,detailJson:true},orderBy:{createdAt:"desc"},distinct:["targetId"]}):[];
  const byId=new Map(rows.map(f=>[f.id,f]));
  return signals.map(s=>{
    const f=byId.get(s.sourceId);
    if(!f||f.reopenCount!==(s.reopenCount??0))return null;
    const proof=quiet.find(a=>a.targetId===f.id)?.detailJson;
    if(f.status==="observing"&&proof&&typeof proof==="object"&&!Array.isArray(proof)&&
      proof.cycle===f.reopenCount&&proof.occurrenceCount===f.occurrenceCount)return "quiet";
    return resolvedStatuses.includes(f.status)?f.status:null;
  });
}

async function autoClose(tx:Tx,item:Incident,at:Date,message:string,verified:boolean,falsePositive=false){
  await tx.incident.update({where:{id:item.id,revision:item.revision},data:{stage:"closed",closedAt:at,
    recovery:message,falsePositive,verifiedAt:verified?at:null,dueAt:null,escalatedAt:null,revision:{increment:1}}});
  await record(tx,item,"autoClose",message,at);
  await tx.auditLog.create({data:{actor:"系统",action:"incidents.autoClose",targetType:"incident",targetId:item.id,
    detailJson:{message,revision:item.revision,verified}}});
}

async function reconcileEnded(tx:Tx,at:Date){
  const ended=await tx.incident.findMany({where:{stage:{in:["pending","working","review","watching"]},endedAt:{not:null},
    signals:{some:{kind:"risk"},none:{OR:[{endedAt:null},{uncertain:true},{kind:"observation"}]}},
    activities:{none:{action:{in:["resume","watch"]}}}},include:{signals:true}});
  if(!ended.length)return;
  const risks=ended.flatMap(i=>i.signals.filter(s=>s.kind==="risk"));
  const verdicts=await riskVerdicts(tx,risks);
  const bySignal=new Map(risks.map((s,i)=>[s.id,verdicts[i]]));
  for(const item of ended){
    const statuses=item.signals.filter(s=>s.kind==="risk").map(s=>bySignal.get(s.id));
    if(statuses.some(v=>!v)){
      // A later cycle can take over pending work, never count it as proof of recovery.
      const unresolved=item.signals.filter(s=>s.kind==="risk"&&!bySignal.get(s.id));
      if(statuses.length===item.signals.length && statuses.every(v=>!v||v==="accepted"||v==="false_positive"||v==="quiet")){
        const next=await tx.incidentSignal.findMany({where:{kind:"risk",incidentId:{not:item.id},
          incident:{businessId:item.businessId},sourceId:{in:unresolved.map(s=>s.sourceId)}},
          select:{sourceId:true,reopenCount:true}});
        if(unresolved.every(s=>next.some(n=>n.sourceId===s.sourceId&&(n.reopenCount??0)>(s.reopenCount??0))))
          await autoClose(tx,item,at,"风险已复发，转入新一轮事件跟踪，未验证业务恢复",false);
      }
      continue;
    }
    if(item.stage==="watching")continue;
    if(statuses.length===item.signals.length && statuses.every(s=>s==="false_positive"||s==="accepted"||s==="quiet")){
      const message=["误报 "+statuses.filter(s=>s==="false_positive").length+" 项","接受风险 "+statuses.filter(s=>s==="accepted").length+" 项",
        "攻击停止 "+statuses.filter(s=>s==="quiet").length+" 项"].join(" · ")+"。按处置结果结案，未验证业务恢复";
      await autoClose(tx,item,at,message,false,statuses.every(s=>s==="false_positive"));
      continue;
    }
    const external=item.signals.filter(s=>(s.kind==="external"||s.kind==="gateway")).length;
    if(external && await tx.incidentActivity.count({where:{incidentId:item.id,action:"externalDismiss"}})!==external)continue;
    await tx.incident.update({where:{id:item.id,revision:item.revision},data:{stage:"watching",watchAt:at,verifiedAt:null,
      recovery:null,dueAt:null,escalatedAt:null,revision:{increment:1}}});
    await record(tx,item,"autoWatch","风险已有处置结论，观察 10 分钟。全部检查通过后自动结案。",at);
  }
}

export async function advanceWorkflows(tx:Tx,at:Date,traffic:Traffic) {
  await reconcileEnded(tx,at);
  const overdue=await tx.incident.findMany({where:{stage:{in:["pending","working"]},dueAt:{lte:at},escalatedAt:null,
    NOT:{endedAt:{not:null},signals:{some:{kind:"host"},every:{kind:"host"}}}}});
  for (const item of overdue) {
    await tx.incident.update({where:{id:item.id},data:{escalatedAt:at,revision:{increment:1}}});
    await record(tx,item,"escalate",item.stage==="pending"?"超过 15 分钟未接手":"处置超过 60 分钟",at,"系统");
  }
  const watching=await tx.incident.findMany({where:{stage:"watching"},include:{signals:true,
    activities:{where:{action:{in:["autoWatch","watch","resume","assign"]}},orderBy:{at:"desc"},take:1,select:{action:true}}}});
  for (const item of watching) {
    const {ok,message}=await recovery(tx,item,at,traffic);
    if(ok && item.activities[0]?.action==="autoWatch"){
      await autoClose(tx,item,at,message,true);
      continue;
    }
    const changed=ok!==!!item.verifiedAt;
    if (!ok && !changed && message===item.recovery) continue;
    await tx.incident.update({where:{id:item.id},data:{verifiedAt:ok?at:null,recovery:message,
      ...(changed && {revision:{increment:1}})}});
    if (changed) await record(tx,item,ok?"verified":"interrupted",message,at);
  }
}
