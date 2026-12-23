import { z } from "zod";
import { incidentAccess,denied } from "@/lib/incident-access";
import { jsonError } from "@/lib/api-auth";
import { assignEndpoint,businessRule } from "@/lib/business";
import { businessEndpoints } from "@/lib/business-traffic";
import { sanitizeText } from "@/lib/detector";
import { ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

const query=z.object({
  section:z.enum(["health","assets","devices","facts","alerts","external-alerts"]),
  business:z.string().max(100).default(""),q:z.string().trim().max(100).default("")
});
const day=86400000;
export async function GET(req:Request){
  const user=await incidentAccess(req);
  if(!user)return jsonError("请重新登录",401);
  if(user.role!=="viewer"||!user.businessIds)return denied(user,"viewer");
  const params=new URL(req.url).searchParams;
  const parsed=query.safeParse(Object.fromEntries(params));
  if(!parsed.success)return jsonError("查询条件无效");
  const {section,business,q}=parsed.data;
  const {page,pageSize}=parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const systems=await prisma.businessSystem.findMany({select:{id:true,name:true,rules:true},orderBy:{name:"asc"}});
  const allowed=new Set(user.businessIds);
  const businesses=systems.filter(s=>allowed.has(s.id)).map(({id,name})=>({id,name}));
  const scope=businesses.filter(b=>!business||business===b.id);
  const names=new Map(scope.map(b=>[b.id,b.name]));
  const ids=[...names.keys()];
  const respond=(data:object)=>Response.json({businesses,...data},{headers:{"Cache-Control":"private, no-store"}});
  const rows:{business:string;title:string;summary:string;at?:Date}[]=[];
  const result=()=>{
    const found=rows.filter(r=>[r.business,r.title,r.summary].join(" ").toLowerCase().includes(q.toLowerCase()));
    const offset=(page-1)*pageSize;
    return respond({rows:found.slice(offset,offset+pageSize),total:found.length});
  };
  const businessId={in:ids};
  if(section==="health"){
    const now=Date.now(),offset=8*3600000;
    const start=Math.floor((now+offset)/day)*day-offset-6*day;
    const [counts,trend]=await Promise.all([
      prisma.incident.groupBy({by:["stage"],where:{businessId},_count:true}),
      prisma.incident.findMany({where:{businessId,openedAt:{gte:new Date(start)}},select:{openedAt:true}})
    ]);
    return respond({counts,trend:Array.from({length:7},(_,i)=>({date:new Date(start+i*day+offset).toISOString().slice(5,10),
      count:trend.filter(r=>Math.floor((+r.openedAt-start)/day)===i).length}))});
  }
  if(!ids.length)return result();
  if(section==="devices"){
    const hosts={select:{name:true}};
    const groups=await prisma.businessSystem.findMany({where:{id:businessId},select:{name:true,agents:{...hosts,where:{status:"active"}},
      devices:hosts,monitors:hosts},orderBy:{name:"asc"}});
    for(const b of groups)for(const key of ["devices","agents","monitors"] as const)
      for(const h of b[key])rows.push({business:b.name,title:sanitizeText(h.name),summary:{devices:"SSH 主机",agents:"统一 Agent",monitors:"服务监控"}[key]});
    return result();
  }
  if(section==="alerts"){
    const where={incident:{businessId},kind:{in:["host","service","traffic","gateway","external","risk","observation"]},
      ...(q&&{OR:[{incident:{businessName:{contains:q}}},{kind:{contains:q}}]})};
    const [total,signals]=await Promise.all([prisma.incidentSignal.count({where}),
      prisma.incidentSignal.findMany({where,select:{title:true,severity:true,endedAt:true,lastSeenAt:true,incident:{select:{businessName:true}}},
        orderBy:[{lastSeenAt:"desc"},{id:"asc"}],skip:(page-1)*pageSize,take:pageSize})]);
    return respond({total,rows:signals.map(s=>({business:s.incident.businessName,title:sanitizeText(s.title),
      summary:s.severity+(s.endedAt?" · 已结束":" · 活跃"),at:s.lastSeenAt}))});
  }
  // Resolve conflicts against all rules before applying the account's allowed businesses.
  const rules=systems.map(s=>({id:s.id,rules:businessRule.array().parse(s.rules)}));
  const endpoints=new Map<string,{business:string;title:string}>();
  for(const e of await businessEndpoints(prisma)){
    const id=assignEndpoint(e,rules).id;
    if(!id||!names.has(id))continue;
    const target={business:names.get(id)!,title:sanitizeText(e.method+" "+e.host+(e.observedPort?":"+e.observedPort:"")+e.normalizedPath.split("?")[0])};
    endpoints.set(e.id,target);
    if(section==="assets")rows.push({...target,summary:"已观测 "+e.hitCount+" 次"});
  }
  if(section==="assets")return result();
  const keys=[...endpoints.keys()];
  for(let n=0;n<keys.length;n+=5000){
    const where={...ELIGIBLE_FACT_WHERE,endpointId:{in:keys.slice(n,n+5000)}};
    if(section==="facts"){
      const facts=await prisma.riskFact.findMany({where,select:{endpointId:true,rule:{select:{name:true}},severity:true,status:true,lastSeenAt:true}});
      for(const f of facts){
        const target=endpoints.get(f.endpointId)!;
        rows.push({...target,title:sanitizeText(f.rule.name),summary:f.severity+" · "+f.status+" · "+target.title,at:f.lastSeenAt});
      }
    }else{
      const alerts=await prisma.externalAlert.findMany({where:{fact:where},
        select:{provider:true,ruleKey:true,receivedAt:true,fact:{select:{endpointId:true}}},orderBy:{receivedAt:"desc"}});
      for(const a of alerts)if(a.fact){
        const target=endpoints.get(a.fact.endpointId)!;
        rows.push({...target,title:sanitizeText(a.provider+" · "+a.ruleKey),summary:target.title,at:a.receivedAt});
      }
    }
  }
  rows.sort((a,b)=>Number(b.at)-Number(a.at));
  return result();
}
