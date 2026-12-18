import type { IdentityBinding } from "@prisma/client";
import { day,localDay } from "./baseline-rules";
import { assignEndpoint,businessRule } from "./business";
import { activeMarks,markExpression } from "./traffic-marks";
import prisma from "./prisma";

type Visit={agentId:string;actor:string|null;ip:string|null;client:string|null;at:Date;status:number|null;
  host:string;observedPort:number;normalizedPath:string;method:string;businessId:string|null;rule:string|null;
  sensitive:number;download:boolean;incomplete:boolean;resumed:boolean;bindingId:string|null};
type Enriched=Visit&{binding?:IdentityBinding;business:string|null};
const hour=(v:Visit)=>new Date(+v.at+28800000).getUTCHours();
function top(values:(string|null)[]){
  const counts=new Map<string,number>();
  for(const value of values)if(value)counts.set(value,(counts.get(value)??0)+1);
  return [...counts].sort((a,b)=>b[1]-a[1]).slice(0,5).map(([value,count])=>({value,count}));
}
function permission(v:Enriched){
  if(!v.business||!v.binding)return "权限未知";
  if(v.binding.denied.includes(v.business))return "明确禁止";
  return v.binding.allowed.includes(v.business)?"已授权":"权限未知";
}
function profile(key:string,visits:Enriched[],now:number,names:Map<string,string>){
  const first=visits[0],binding=first.binding;
  const success=visits.filter(v=>v.status!==null&&v.status>=200&&v.status<300);
  const recent=success.filter(v=>+v.at>=now-day&&!v.resumed);
  const history=success.filter(v=>+v.at<now-day&&!v.resumed&&!v.incomplete&&permission(v)!=="明确禁止");
  const days=new Set(history.map(v=>localDay(+v.at))).size;
  const clients=new Set(history.map(v=>v.client).filter(Boolean));
  const hours=new Set(history.flatMap(v=>[hour(v),(hour(v)+1)%24,(hour(v)+23)%24]));
  const systems=new Set(history.map(v=>v.business).filter(Boolean));
  const signals=new Map<string,Enriched>();
  function flag(reason:string,v:Enriched){
    if(!signals.has(reason))signals.set(reason,v);
  }
  if(binding){
    const seen=new Map<string,Enriched>();
    for(const v of recent){
      if(permission(v)==="明确禁止")flag("受限业务返回 2xx，疑似越权",v);
      if(v.client&&v.ip&&v.actor){
        for(const other of seen.values()){
          if(+other.at-+v.at<=300000&&v.ip!==other.ip&&v.client!==other.client&&v.actor!==other.actor)
            flag("5 分钟内多指纹、不同来源 IP与不同终端类型并用，疑似共享",other);
        }
        seen.set(v.client,v);
      }
      if(days<3||history.length<10)continue;
      if(v.client&&clients.size&&!clients.has(v.client))flag("首次见到该终端类型",v);
      if(!hours.has(hour(v)))flag("偏离常用时段超过 1 小时",v);
      if(v.business&&systems.size&&!systems.has(v.business))flag("新增跨业务访问",v);
    }
  }
  const business=(v:Enriched)=>v.business?names.get(v.business)??"业务已移除":"未归属";
  const scope=new Map<string,{name:string;permission:string;count:number;sensitive:number}>();
  for(const v of visits){
    const k=v.business+"/"+permission(v);
    const group=scope.get(k)??{name:business(v),permission:permission(v),count:0,sensitive:0};
    group.count++;group.sensitive+=v.sensitive;scope.set(k,group);
  }
  const evidence=[...new Map(visits.filter(v=>v.binding).map(v=>[v.binding!.id,v.binding!])).values()];
  return {key,binding,actor:first.actor,agentId:first.agentId,at:first.at,since:visits.at(-1)!.at,count:visits.length,
    sessions:new Set(visits.map(v=>v.actor).filter(Boolean)).size,days,history:history.length,
    scope:[...scope.values()],clients:top(visits.map(v=>v.client)),ips:top(visits.map(v=>v.ip)),
    hours:top(visits.map(v=>String(hour(v)).padStart(2,"0")+" 时")),
    sensitive:visits.reduce((sum,v)=>sum+v.sensitive,0),reads:visits.filter(v=>v.sensitive>0).length,
    incomplete:visits.filter(v=>v.incomplete).length,downloads:visits.filter(v=>v.download).length,
    evidence:evidence.slice(0,8),evidenceCount:evidence.length,
    signals:[...signals].map(([reason,v])=>({reason,at:v.at,api:v.method+" "+v.normalizedPath,
      business:business(v),evidence:v.binding?.evidence,client:v.client,ip:v.ip,status:v.status}))};
}

export async function identityReport(q:{assetId:string;view:string;q:string;page:number}){
  const {assetId,view}=q,now=Date.now(),skip=(q.page-1)*10;
  if(!await prisma.asset.findFirst({where:{id:assetId,inventoryExcluded:false},select:{id:true}}))return null;
  const [sources,agents,businesses]=await Promise.all([
    prisma.identitySource.findMany({where:{assetId},orderBy:{createdAt:"asc"},select:{id:true,issuer:true,kind:true,tokenUntil:true}}),
    prisma.agentNode.findMany({where:{status:"active"},select:{id:true,name:true}}),
    prisma.businessSystem.findMany({select:{id:true,name:true,rules:true},orderBy:{name:"asc"}})
  ]);
  const meta={sources,agents,businesses:businesses.map(({id,name})=>({id,name}))};
  if(view==="history"){
    const where={source:{assetId},OR:[{subject:{contains:q.q}},{actor:{contains:q.q}},{evidence:{contains:q.q}}]};
    const [history,total]=await Promise.all([prisma.identityBinding.findMany({where,orderBy:[{createdAt:"desc"},{id:"asc"}],skip,take:10}),
      prisma.identityBinding.count({where})]);
    return {...meta,history,total,rows:[],summary:null};
  }
  const rules=await activeMarks(prisma),marks=new Map(rules.map(r=>[r.id,r.spec]));
  const systems=businesses.map(b=>({...b,rules:businessRule.array().safeParse(b.rules).data??[]}));
  const names=new Map(systems.map(b=>[b.id,b.name]));
  // Match at event time. A revoked mapping never attributes even historical observations.
  const visits=await prisma.$queryRaw<Visit[]>`
    SELECT v."agentId",CASE WHEN v."identitySeen" AND NOT v.anonymous AND v.actor ~ '^act_[a-f0-9]{20}$' THEN v.actor END actor,
      CASE WHEN v."sourceBasis" IN ('proxy','peer') THEN v.ip END ip,
      CASE WHEN v."uaSeen" AND v."clientType" IN ('browser','mini','app','service','script','bot','scanner') THEN v."clientType" END client,
      v."occurredAt" at,v."httpStatus" status,a.host,e."observedPort",e."normalizedPath",e.method,e."businessId",${markExpression(rules)} rule,
      v.sensitive,v.download,v.incomplete,v.resumed,b.id "bindingId"
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    LEFT JOIN ("IdentityBinding" b JOIN "IdentitySource" s ON s.id=b."sourceId") ON s."assetId"=a.id
      AND v."identitySeen" AND NOT v.anonymous AND b."agentId"=v."agentId" AND b.actor=v.actor
      AND b."revokedAt" IS NULL AND b."startsAt"<=v."occurredAt" AND b."expiresAt">v."occurredAt"
    WHERE a.id=${assetId} AND v."occurredAt">=${new Date(now-30*day)} AND v."occurredAt"<=${new Date(now)}
      AND e."resourceKind" IN ('api','file') ORDER BY v."occurredAt" DESC,v.id LIMIT 30001`;
  const truncated=visits.length>30000;
  if(truncated)visits.pop();
  const ids=[...new Set(visits.flatMap(v=>v.bindingId?[v.bindingId]:[]))];
  const bindings=new Map((ids.length?await prisma.identityBinding.findMany({where:{id:{in:ids},revokedAt:null}}):[]).map(b=>[b.id,b]));
  const groups=new Map<string,Enriched[]>();
  let known=0,unidentified=0;
  for(const v of visits){
    const binding=v.actor&&v.bindingId?bindings.get(v.bindingId):undefined;
    const key=binding?binding.sourceId+"/"+binding.subject:v.actor?v.agentId+"/"+v.actor:"unidentified";
    if(binding)known++;
    if(!v.actor)unidentified++;
    const group=groups.get(key)??[];
    group.push({...v,binding,business:marks.get(v.rule??"")?.businessId??assignEndpoint(v,systems).id});
    groups.set(key,group);
  }
  const all=[...groups].map(([k,group])=>profile(k,group,now,names));
  const matches=all.filter(p=>((view==="known"&&p.binding)||(view==="anonymous"&&!p.binding)||(view==="attention"&&p.signals.length)||view==="all")&&
    (!q.q||p.key.includes(q.q)||groups.get(p.key)?.some(v=>v.actor?.includes(q.q)||v.binding?.organization.includes(q.q))));
  return {...meta,summary:{visits:visits.length,truncated,known,unidentified,accounts:all.filter(p=>p.binding).length,
    attention:all.filter(p=>p.signals.length).length},total:matches.length,rows:matches.slice(skip,skip+10),history:[]};
}
export type IdentityReport=NonNullable<Awaited<ReturnType<typeof identityReport>>>;
