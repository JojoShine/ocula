import {businessVisit} from "@/lib/health-checks";
import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { networkMonitorKinds } from "@/lib/availability";
import { Prisma, type Incident } from "@prisma/client";
import { z } from "zod";
import { assignEndpoint, businessRule } from "./business";
import { windowMs } from "./business-health";
import { businessEndpoints } from "./business-traffic";
import type { ReviewedSignal } from "./incidents";
import { riskGuidance, compareVersions, elevated, networkSummary, recommendations, type NetSample, type CallEdge } from "./diagnosis";
import prisma from "./prisma";

export function callEdges(from:Date,to:Date,businessId?:string) {
  return prisma.$queryRaw<CallEdge[]>`
    SELECT "callerId","businessId","monitorIds",sum(requests)::float8 AS requests,sum(failures)::float8 AS failures
    FROM "BusinessCall" WHERE "at" > ${from} AND "at" <= ${to}
    ${businessId?Prisma.sql`AND ("callerId"=${businessId} OR "businessId"=${businessId})`:Prisma.empty}
    GROUP BY 1,2,3 ORDER BY failures DESC,requests DESC`;
}

type Traffic = {requests:number;known:number;failures:number;sensitive:number;bytes:number};
async function requestTrend(businessId:string,at:number) {
  const pairs=await serverErrorPairs(prisma,new Date(at-2*windowMs),new Date(at));
  const [systems,inventory,visits]=await Promise.all([
    prisma.businessSystem.findMany({select:{id:true,rules:true}}),
    businessEndpoints(prisma),
    prisma.$queryRaw<(Traffic & {endpointId:string;recent:boolean})[]>`
      SELECT "endpointId","occurredAt" > ${new Date(at-windowMs)} AS recent,
        count(*)::int AS requests,count("httpStatus")::int AS known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int AS failures,
        sum(sensitive)::float8 AS sensitive,sum(bytes)::float8 AS bytes
      FROM "ApiVisit" v WHERE ${businessVisit} AND "occurredAt" > ${new Date(at-2*windowMs)} AND "occurredAt" <= ${new Date(at)} ${countedErrors(pairs)}
      GROUP BY 1,2`,
  ]);
  const groups=systems.map(s=>({id:s.id,rules:businessRule.array().parse(s.rules)}));
  const endpoints=new Map(inventory.map(e=>[e.id,e]));
  const current:Traffic={requests:0,known:0,failures:0,sensitive:0,bytes:0};
  const before={...current};
  for (const v of visits) {
    const e=endpoints.get(v.endpointId);
    if (!e || assignEndpoint(e,groups).id!==businessId) continue;
    const row=v.recent?current:before;
    row.requests+=v.requests;
    row.known+=v.known;
    row.failures+=v.failures;
    row.sensitive+=v.sensitive;
    row.bytes+=v.bytes;
  }
  return {current:current.requests?current:null,before:before.requests?before:null};
}

const rate = z.number().finite().nonnegative().optional();
const metrics = z.object({rxBps:rate,txBps:rate});
async function networkEvidence(businessId:string,at:number,monitorIds:string[]) {
  const range={gt:new Date(at-windowMs*2),lte:new Date(at)};
  const bound={businesses:{some:{id:businessId}}};
  const select={name:true,id:true};
  const [agents,devices,hosts,monitors]=await Promise.all([
    prisma.agentNode.findMany({where:bound,select}),
    prisma.sshDevice.findMany({where:bound,select}),
    prisma.hostSample.findMany({where:{at:range,OR:[{agent:bound},{ssh:bound}]},
      select:{agentId:true,sshId:true,at:true,rxBps:true,txBps:true,retransPerSec:true,cpu:true,memory:true}}),
    prisma.serviceMonitor.findMany({where:{OR:[bound,{id:{in:monitorIds}}],kind:{in:networkMonitorKinds}},
      select:{id:true,name:true,kind:true,ifIndex:true,checks:{where:{at:range},select:{at:true,ok:true,metrics:true}}}}),
  ]);
  const sources=[...agents.map(a=>({...a,type:"探针"})),...devices.map(d=>({...d,type:"SSH"}))];
  const hostRows=sources.map(s=>{
    const points=hosts.filter(h=>(s.type==="SSH"?h.sshId:h.agentId)===s.id);
    const samples=points.map(h=>({at:+h.at,rx:h.rxBps,tx:h.txBps,loss:false}));
    function peak(key:"cpu"|"memory"|"retransPerSec") {
      const values=points.flatMap(h=>+h.at>at-windowMs && h[key]!==null?[h[key]]:[]);
      return values.length?Math.max(...values):null;
    }
    return {name:s.name,type:s.type,...networkSummary(samples,at),cpu:peak("cpu"),memory:peak("memory"),retrans:peak("retransPerSec")};
  });
  const links=monitors.map(m=>{
    const samples:NetSample[]=m.checks.map(c=>{
      const parsed=metrics.safeParse(c.metrics);
      const value=parsed.success && c.ok?parsed.data:null;
      return {at:+c.at,rx:value?.rxBps??null,tx:value?.txBps??null,loss:!c.ok};
    });
    return {name:m.name,type:m.kind.toUpperCase()+(m.ifIndex?" #"+m.ifIndex:""),
      ...networkSummary(samples,at),cpu:null,memory:null,retrans:null};
  });
  return {network:[...hostRows,...links],nodes:new Map(monitors.map(m=>[m.id,m.name]))};
}

export async function incidentDiagnosis(item:Incident & {signals:ReviewedSignal[]},scope?:string[]) {
  const {businessId,signals}=item;
  const gatewayTips=signals.some(s=>s.kind==="gateway")?["对照网关错误日志，检查上游服务监听端口、连接拒绝及超时。没有新请求时无法确认恢复。"]:[];
  const riskCodes=signals.flatMap(s=>s.kind==="external"?["EXT_FEED_"]:s.kind==="risk"?[s.review?.code??"unknown"]:[]);
  const peak=signals.filter(s=>s.kind==="traffic").sort((a,b)=>(b.failures??0)-(a.failures??0))[0];
  const end=peak?.observedAt??item.lastSeenAt;
  if (businessId.startsWith("unassigned:")) return {
    at:+end,since:+end-windowMs,current:null,before:null,network:[],paths:[],versions:[],changes:[],
    tips:businessId.startsWith("unassigned:host:")?["多个业务共用这台主机。请在主机详情核对告警与日志，结合业务监控确认实际影响。"]:
      [...gatewayTips,...riskGuidance(riskCodes),"暂未确定业务归属，请从事件时间线核对告警或风险证据。确认接口归属后，可在业务系统中配置匹配规则。"],
  };
  const start=new Date(+end-windowMs);
  const [trend,changes,allEdges]=await Promise.all([
    requestTrend(businessId,+end),
    prisma.businessChange.findMany({where:{businessId,at:{gt:new Date(+end-30*60000),lte:end}},orderBy:{at:"desc"},
      select:{kind:true,version:true,summary:true,source:true,at:true}}),
    callEdges(start,end,businessId),
  ]);
  const edges=scope?allEdges.filter(e=>scope.includes(e.businessId) && scope.includes(e.callerId)):allEdges;
  const latest=changes.find(c=>c.kind!=="config");
  const since=latest && latest.at>start ? latest.at : start;
  // Each count describes the minute ending at its timestamp. Skip minutes spanning a rollout.
  const [{network,nodes},versions,names]=await Promise.all([
    networkEvidence(businessId,+end,edges.flatMap(e=>e.monitorIds)),
    prisma.businessCall.groupBy({by:["version","callerId","source"],
      where:{businessId,callerId:scope?{in:scope}:undefined,at:{gte:new Date(+since+60000),lte:end}},_sum:{requests:true,failures:true}}),
    prisma.businessSystem.findMany({where:{id:{in:[...new Set(edges.flatMap(e=>[e.callerId,e.businessId]))]}},
      select:{id:true,name:true}}),
  ]);
  const businesses=new Map(names.map(s=>[s.id,s.name]));
  const paths=edges.map(e=>({
    caller:businesses.get(e.callerId)??"未知业务",receiver:businesses.get(e.businessId)??"未知业务",
    hops:e.monitorIds.map(id=>nodes.get(id)??"节点已移除"),outgoing:e.callerId===businessId,
    requests:e.requests,failures:e.failures,
  }));
  const totals=(v:{_sum:{requests:number|null;failures:number|null}})=>({requests:v._sum.requests??0,failures:v._sum.failures??0});
  const cohorts=versions.map(v=>({version:v.version,source:v.source,callerId:v.callerId,
    caller:businesses.get(v.callerId)??"已移除业务",...totals(v)}));
  const downstream=paths.filter(p=>p.outgoing && elevated(p));
  const {before,current}=trend;
  const tips=recommendations({
    network,changes:changes.length,traffic:!!peak,riskCodes,
    busy:signals.filter(s=>s.kind==="host" && !s.fingerprint.endsWith(":stale")).map(s=>s.title),
    version:peak && latest && compareVersions(cohorts,latest.version)?latest.version:null,
    downstream:[...new Set(downstream.map(o=>o.receiver))],
    sensitiveGrowth:!!before && !!current && current.sensitive>=Math.max(20,3*before.sensitive),
  });
  return {at:+end,since:+since,...trend,network,paths,versions:cohorts,tips:[...gatewayTips,...tips],changes:changes.map(c=>({...c,at:c.at.toISOString()}))};
}
