import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { createHash } from "node:crypto";
import type { Prisma } from "@prisma/client";
import { assignEndpoint,businessRule } from "./business";
import { activeMarks,markExpression,peerInfo } from "./traffic-marks";
import { egressSubject,flowRow } from "./flow-window";
import { sessionHost } from "./session-host";
import { type Dimension,type Values,type Traffic,step } from "./baseline-rules";

type DB=Prisma.TransactionClient;
type Visit={observedBy:string[];agentId:string;at:Date;actor:string|null;ip:string|null;sourceBasis:string;status:number|null;endpoint:string;api:string;
  host:string;observedPort:number;normalizedPath:string;businessId:string|null;trafficClass:string;classConfidence:string;classReason:string;
  incomplete:boolean;anonymous:boolean;download:boolean;sensitive:number;hashes:string[];bytes:number;rule:string|null;
  learningIssue:string|null;manual:boolean;uaSeen:boolean|null;clientType:string;reviewed:boolean;learnable:boolean;alerted:boolean;identitySeen:boolean|null;resumed:boolean;unsafe:boolean};
export function objectId(kind:Dimension,agent:string,subject:string,cohort:string){
  return createHash("sha256").update(JSON.stringify([kind,agent,subject,cohort])).digest("hex");
}
function group(id:string,kind:Dimension,agentId:string,subject:string,cohort:string,label:string,businessId:string|null,zone:string){
  return {id,kind,agentId,subject,cohort,label,businessId,zone,
    traffic:undefined as Traffic|undefined,
    accepted:undefined as {apis:Set<string>;systems:Set<string>;sources:Set<string>;actors:Set<string>}|undefined,
    values:{} as Values,features:new Set<string>(),classification:new Set<string>(),blocks:new Set<string>(),sources:new Set<string>(),actors:new Set<string>(),
    apis:new Set<string>(),systems:new Set<string>(),hashes:new Set<string>(),peers:new Set<string>(),errors:0,linked:false};
}
type Group=ReturnType<typeof group>;
type Groups=Map<string,Group>;
function entry(groups:Groups,kind:Dimension,agentId:string,subject:string,cohort:string,label:string,businessId:string|null=null,zone=""){
  const id=objectId(kind,agentId,subject,cohort);
  const prior=groups.get(id);
  if(prior)return prior;
  const next=group(id,kind,agentId,subject,cohort,label,businessId,zone);
  groups.set(id,next);
  return next;
}
function feature(g:Group,value:string){
  if(g.features.size<32)g.features.add(value);
}
function add(g:Group,key:string,value:number){
  g.values[key]=(g.values[key]??0)+value;
}
function continuous(points:number[],start:number){
  return points.length>=3&&[...points,start+step].every((t,i)=>t-(points[i-1]??start)<115000);
}
export async function collect(db:DB,start:number,replay?:{agentId:string;scope:string}){
  const groups:Groups=new Map();
  const at={gte:new Date(start),lt:new Date(start+step)};
  const rules=await activeMarks(db);
  const marks=new Map(rules.map(r=>[r.id,r.spec]));
  const agents=await db.agentNode.findMany({where:{status:"active"},select:{id:true,name:true,mode:true,collectionPolicy:true}});
  const active=new Map(agents.map(a=>[a.id,a]));
  const businesses=(await db.businessSystem.findMany({select:{id:true,name:true,rules:true}}))
    .map(b=>({...b,rules:businessRule.array().safeParse(b.rules).data??[]}));
  const names=new Map(businesses.map(b=>[b.id,b.name]));
  const hosts=await db.hostSample.findMany({where:{at},orderBy:{at:"asc"},select:{at:true,sshId:true,agentId:true,
    cpu:true,memory:true,disk:true,txBps:true,rxBps:true,tcp:true,load1:true,ssh:{select:{name:true,paused:true}}}});
  const gaps=new Set<string>();
  const times=new Map<string,number[]>(),counts=new Map<string,Values>();
  for(const h of hosts){
    const agent=h.agentId?active.get(h.agentId):null;
    if(!agent&&(!h.ssh||h.ssh.paused))continue;
    const id=agent?.id??"ssh:"+h.sshId;
    const g=entry(groups,"host",id,id,"host",agent?.name??h.ssh?.name??id);
    const series=times.get(id)??[],n=counts.get(id)??{};
    series.push(+h.at);times.set(id,series);
    for(const key of ["cpu","memory","disk","txBps","rxBps","tcp","load1"] as const){
      const v=h[key];if(v===null)continue;
      add(g,key,v);n[key]=(n[key]??0)+1;
    }
    counts.set(id,n);
  }
  const hostAlerts=await db.hostAlert.findMany({where:{openedAt:{lt:at.lt},OR:[{resolvedAt:null},{resolvedAt:{gte:at.gte}}]},
    select:{agentId:true,sshId:true,metric:true}});
  for(const g of groups.values()){
    const n=counts.get(g.agentId)!;
    for(const k of Object.keys(g.values))g.values[k]/=n[k];
    if(!continuous(times.get(g.agentId)!,start))gaps.add(g.agentId);
    if(hostAlerts.some(a=>(a.agentId??"ssh:"+a.sshId)===g.agentId))g.blocks.add("主机告警窗口");
  }
  for(const a of agents){
    const p=a.collectionPolicy;
    if(a.mode==="unified"&&p&&typeof p==="object"&&!Array.isArray(p)&&p.host===true&&!times.has(a.id))gaps.add(a.id);
  }
  const risks=await db.observationRisk.findMany({where:{firstAt:{lt:at.lt},lastAt:{gte:at.gte},status:{in:["open","confirmed","allowed"]}},
    select:{kind:true,subject:true,agentId:true,status:true,codes:true}});
  const unresolved=new Map(risks.map(r=>[r.agentId+"/"+r.kind+"/"+r.subject,r]));
  const pairs=replay?.scope==="network"?new Map<string,string>():await serverErrorPairs(db,at.gte,at.lt,replay?.agentId);
  const visits=replay?.scope==="network"?[]:await db.$queryRaw<Visit[]>`
    SELECT v."agentId",v."occurredAt" at,v.actor,v.ip,v."sourceBasis",v."httpStatus" status,coalesce(i."logicalId",e.id) endpoint,
      e.method||' '||a.host||e."normalizedPath" api,a.host,e."observedPort",e."normalizedPath",e."businessId",v."trafficClass",
      v."observedBy",v."classConfidence",v."classReason",v."learningIssue",v."uaSeen",v."clientType",o.category IS NOT NULL AS manual,v.learnable,v.incomplete,v.anonymous,v.download,v.sensitive,v.hashes,v.bytes,v."identitySeen",v.resumed,
      EXISTS(SELECT FROM jsonb_array_elements(v.alerts) x WHERE NOT EXISTS(
        SELECT FROM "FactEvidence" f JOIN "RiskFact" r ON r.id=f."factId" JOIN "RiskRule" rr ON rr.id=r."ruleId"
        WHERE f."occurredAt"=v."occurredAt" AND f."agentId"=v."agentId" AND r."endpointId"=v."endpointId"
          AND r.status='false_positive' AND rr.code=x->>'code')) alerted,${markExpression(rules)} AS rule,
      EXISTS(SELECT FROM "FactEvidence" f JOIN "RiskFact" r ON r.id=f."factId" WHERE f."occurredAt"=v."occurredAt"
        AND f."agentId"=v."agentId" AND r."endpointId"=v."endpointId" AND r.status='false_positive') reviewed,
      EXISTS(SELECT FROM "FactEvidence" f JOIN "RiskFact" r ON r.id=f."factId" WHERE f."occurredAt"=v."occurredAt"
        AND f."agentId"=v."agentId" AND r."endpointId"=v."endpointId" AND r.status<>'false_positive') unsafe
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    LEFT JOIN "TrafficOverride" o ON o."agentId"=v."agentId" AND o."endpointId"=v."endpointId" AND o."clientType"=v."clientType"
      AND o.category=v."trafficClass"
    LEFT JOIN "ApiIdentity" i ON i.id=e.id
    WHERE (${replay?.agentId??""}='' OR v."agentId"=${replay?.agentId??""}) AND v."occurredAt">=${at.gte} AND v."occurredAt"<${at.lt} AND v."classReason"<>'' ${countedErrors(pairs)}
      AND NOT a."inventoryExcluded" AND e."resourceKind" IN ('api','file') ORDER BY v."occurredAt",v.id LIMIT 20001`;
  for(const v of visits){
    if(!active.has(v.agentId))continue;
    const mark=marks.get(v.rule??"");
    const cohort=mark?.category??v.trafficClass;
    const business=mark?.businessId??assignEndpoint(v,businesses).id;
    const ip=v.sourceBasis==="peer"||v.sourceBasis==="proxy"?v.ip:null;
    const actor=v.identitySeen&&v.actor?.startsWith("act_")?v.actor:null;
    const manual=!!mark?.category||v.manual;
    const supported=cohort==="user"&&business&&actor&&ip&&v.uaSeen&&["app","mini"].includes(v.clientType);
    const classified=["user","partner","internal","health","scheduled"].includes(cohort)
      &&(manual||v.classConfidence!=="low"||supported);
    const ids=[entry(groups,"api",v.agentId,v.endpoint,cohort,v.api,business)];
    if(business)ids.push(entry(groups,"business",v.agentId,business,cohort,names.get(business)??business,business));
    if(actor)ids.push(entry(groups,"actor",v.agentId,actor,cohort,actor));
    if(ip)ids.push(entry(groups,"ip",v.agentId,ip,cohort,ip));
    const incomplete=v.incomplete||!v.status||v.resumed||!!v.sensitive&&!v.hashes.length;
    const risk=v.unsafe||v.alerted||v.anonymous||v.status===401||v.status===403||unresolved.has(v.agentId+"/reading/"+actor);
    const issue=v.learningIssue==="signal"||v.learningIssue==="field"||v.learningIssue==="finding"&&!v.reviewed;
    const logOnly=v.observedBy.some(k=>k.startsWith("log:"))&&!v.observedBy.includes("network");
    const legacy=!v.learningIssue&&!v.learnable&&!v.sensitive&&!v.download&&!manual&&!supported&&!v.reviewed&&!!v.status&&v.status<400;
    for(const g of ids){
      if(visits.length>20000)g.blocks.add("窗口超过处理上限，统计不完整");
      if(cohort==="unknown"||cohort==="health"){
        const reason=mark?.category?"流量标记规则":manual?"人工指定用途":v.classReason;
        g.classification.add(reason==="客户端与调用关系不足"?"未采集到客户端标识，缺少可匹配的调用特征":reason);
      }
      if(!classified)g.blocks.add("流量用途待核实");
      if(incomplete)g.blocks.add("缺少响应、状态或完整观测");
      if(risk)
        g.blocks.add("风险或异常访问");
      if(issue)
        g.blocks.add("存在其他安全信号或未核实字段");
      if(cohort==="user"&&classified){
        if(!ip)g.blocks.add("缺少可信来源 IP");
        if(!v.uaSeen)g.blocks.add("缺少客户端信息");
        if(legacy)
          g.blocks.add("历史记录缺少准入依据");
      }
      if(mark?.trust==="watch")g.blocks.add("标记为持续关注");
      if(cohort==="user"){
        const t=g.traffic??={values:{requests:0,bytes:0},logs:0,trusted:0,risk:0,incomplete:0,uncertain:0};
        const trusted=classified&&ip&&v.uaSeen&&!legacy&&!logOnly;
        const aggregate=g.kind==="business"||g.kind==="api";
        if(logOnly){
          t.logs++;
          if(!aggregate)g.blocks.add("日志缺少可信身份依据");
        }
        if(incomplete)t.incomplete++;
        else if(risk||issue||mark?.trust==="watch")t.risk++;
        else if(!trusted&&(!aggregate||legacy||(!classified&&!logOnly)||(!logOnly&&(!ip||!v.uaSeen))))t.uncertain++;
        else {
          const sets=g.accepted??={apis:new Set<string>(),systems:new Set<string>(),sources:new Set<string>(),actors:new Set<string>()};
          t.values.requests++;t.values.bytes+=v.bytes;
          sets.apis.add(v.endpoint);
          if(business)sets.systems.add(business);
          if(trusted){
            t.trusted++;
            sets.sources.add(ip);
            if(actor)sets.actors.add(actor);
          }
        }
      }
      if(ip)g.sources.add(ip);
      if(actor)g.actors.add(actor);
      if(business)g.systems.add(business);
      if(g.kind==="api"&&ip)feature(g,"来源 "+ip);
      if(g.kind==="actor"||g.kind==="ip"){
        feature(g,v.api);if(business)feature(g,"业务 "+names.get(business));
      }
      g.apis.add(v.endpoint);
      for(const hash of v.hashes)g.hashes.add(hash);
      add(g,"requests",1);add(g,"downloads",Number(v.download));add(g,"bytes",v.bytes);
      if(v.status&&v.status>=400)g.errors++;
    }
  }
  const windows=replay?.scope==="api"?[]:await db.flowWindow.findMany({where:{at,agentId:replay?.agentId},orderBy:{at:"asc"},select:{agentId:true,batchId:true,at:true,rows:true,skipped:true,omitted:true}});
  const flowTimes=new Map<string,number[]>(),incomplete=new Set<string>();
  for(const w of windows){
    if(!active.has(w.agentId))continue;
    const list=flowTimes.get(w.agentId)??[];
    list.push(+w.at);flowTimes.set(w.agentId,list);
    if(w.skipped||w.omitted)incomplete.add(w.agentId);
    const rows=flowRow.array().parse(w.rows);
    const host=sessionHost(w.agentId,new Set(rows.map(r=>r.local)));
    for(const [i,r] of rows.entries()){
      if((r.direction!=="out"&&r.direction!=="udp_out")||host.isSelf(r.remote))continue;
      const subject=egressSubject(r);
      const info=peerInfo(rules,{...r,agentId:w.agentId,session:w.batchId+":"+i,at:w.at,port:r.remotePort});
      const zone=info.internal?"内网":"公网";
      const targets=[entry(groups,"network",w.agentId,subject,zone,subject,info.mark?.businessId??null,zone)];
      if(r.process)targets.push(entry(groups,"process",w.agentId,r.process,zone,r.process,null,zone));
      const risk=unresolved.get(w.agentId+"/egress/"+subject);
      for(const g of targets){
        if(risk)g.blocks.add(risk.status==="allowed"?"临时白名单":"外联风险待核实或已确认");
        if(info.mark?.trust==="watch")g.blocks.add("标记为持续关注");
        if(risk?.codes.some(c=>c==="sequence"||c==="linked"))g.linked=true;
        g.peers.add(subject);
        if(g.kind==="process")feature(g,subject);
        if(r.domain)feature(g,"域名 "+r.domain);
        if(r.process&&g.kind==="network")feature(g,"进程 "+r.process);
        add(g,"tx",r.tx);add(g,"rx",r.rx);add(g,"connections",1);
        if(r.last&&r.since)g.values.duration=Math.max(g.values.duration??0,(r.last-r.since)/1000);
      }
    }
  }
  for(const g of groups.values()){
    if(gaps.has(g.agentId)||!Object.keys(g.values).length)g.blocks.add("节点采样中断或缺失");
    if(g.kind==="network"||g.kind==="process"){
      g.values.peers=g.peers.size;
      if(incomplete.has(g.agentId)||!continuous(flowTimes.get(g.agentId)??[],start))g.blocks.add("会话窗口缺失或有丢弃");
    }
    if(g.values.requests){
      if(g.traffic&&g.accepted){
        const t=g.traffic,sets=g.accepted;
        t.values.apis=sets.apis.size;t.values.systems=sets.systems.size;
        if(t.trusted){t.values.sources=sets.sources.size;t.values.actors=sets.actors.size;}
      }
      if(gaps.has(g.agentId)||visits.length>20000||g.blocks.has("标记为持续关注"))g.traffic=undefined;
      Object.assign(g.values,{sources:g.sources.size,actors:g.actors.size,apis:g.apis.size,systems:g.systems.size,
        sensitive:g.hashes.size,errors:g.errors*100/g.values.requests});
    }
  }
  return [...groups.values()];
}
