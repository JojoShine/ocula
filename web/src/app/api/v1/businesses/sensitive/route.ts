import {z} from "zod";
import {jsonError,requireAdminSession} from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import {assignEndpoint,businessRule} from "@/lib/business";
import {windowMs} from "@/lib/business-health";
import {ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "@/lib/fact-eligibility";

const query=z.object({
  at:z.coerce.number().int().positive(),
  page:z.coerce.number().int().min(1).max(100000).default(1),
  auth:z.enum(["all","seen","missing"]).default("all"),
});
const size=10;

async function details({at,page,auth}:z.infer<typeof query>) {
  const window={occurredAt:{gt:new Date(at-windowMs),lte:new Date(at)},sensitive:{gt:0}};
  const counts=await prisma.apiVisit.groupBy({by:["endpointId","anonymous"],where:window,_count:{_all:true}});
  const ids=[...new Set(counts.map(c=>c.endpointId))];
  const [groups,apis]=await Promise.all([
    prisma.businessSystem.findMany({select:{id:true,name:true,rules:true}}),
    prisma.apiEndpoint.findMany({where:{id:{in:ids},resourceKind:"api",asset:{inventoryExcluded:false}},
      select:{id:true,businessId:true,method:true,normalizedPath:true,observedPort:true,asset:{select:{host:true}}}}),
  ]);
  const systems=groups.map(g=>({...g,rules:businessRule.array().safeParse(g.rules).data??[]}));
  const names=new Map(systems.map(s=>[s.id,s.name]));
  const assigned=new Map<string,{id:string;host:string;business:string;normalizedPath:string;observedPort:number;method:string}>();
  for(const {asset,...ep} of apis){
    const {id}=assignEndpoint({...ep,host:asset.host},systems);
    const business=id?names.get(id):undefined;
    if(business!==undefined)assigned.set(ep.id,{...ep,host:asset.host,business});
  }
  let seen=0,missing=0;
  for(const c of counts)if(assigned.has(c.endpointId)){
    if(c.anonymous)missing+=c._count._all;
    else seen+=c._count._all;
  }
  const total=auth==="all"?seen+missing:auth==="seen"?seen:missing;
  const current=Math.min(page,Math.max(1,Math.ceil(total/size)));
  const visits=total?await prisma.apiVisit.findMany({
    where:{...window,endpointId:{in:[...assigned.keys()]},anonymous:auth==="all"?undefined:auth==="missing"},
    orderBy:[{occurredAt:"desc"},{id:"desc"}],take:size,skip:(current-1)*size,
    select:{id:true,endpointId:true,occurredAt:true,httpStatus:true,anonymous:true,sensitiveTypes:true},
  }):[];
  // Link only this exchange. A different visit to the same API is not evidence.
  const visitId={in:visits.map(v=>v.id)};
  const evidence={...RISK_EVIDENCE_WHERE,visitId,fact:{...ELIGIBLE_FACT_WHERE,endpointId:{in:visits.map(v=>v.endpointId)}}};
  const now=new Date();
  const [facts,samples,packets]=await Promise.all([
    prisma.factEvidence.findMany({where:evidence,select:{visitId:true,
      fact:{select:{id:true,endpointId:true,status:true,rule:{select:{name:true}}}}}}),
    prisma.endpointSample.findMany({where:{visitId,ciphertext:{not:null},expiresAt:{gt:now},agent:{samplePackets:true,status:"active"}},
      select:{id:true,endpointId:true,visitId:true,authType:true,expiresAt:true,agent:{select:{name:true}}}}),
    prisma.factEvidence.findMany({where:{...evidence,maskedRequestJson:{path:["businessSnapshot"],equals:true},
      AND:{maskedRequestJson:{path:["packetSnapshot"],equals:true}},agent:{status:"active"},
      vault:{is:{OR:[{expiresAt:null},{expiresAt:{gt:now}}]}}},
      select:{id:true,visitId:true,authType:true,agent:{select:{name:true}},fact:{select:{endpointId:true}},vault:{select:{expiresAt:true}}}}),
  ]);
  const rows=visits.map(v=>{
    const risk=packets.find(p=>p.visitId===v.id && p.fact.endpointId===v.endpointId);
    const sample=samples.find(s=>s.visitId===v.id && s.endpointId===v.endpointId);
    const packet=risk?{id:risk.id,agent:risk.agent,rule:"风险证据",authType:risk.authType,expiresAt:risk.vault?.expiresAt?.toISOString()}
      :sample?{id:sample.id,agent:sample.agent,rule:"普通采样",authType:sample.authType,expiresAt:sample.expiresAt.toISOString()}:null;
    const risks=facts.filter(f=>f.visitId===v.id && f.fact.endpointId===v.endpointId)
      .map(({fact})=>({id:fact.id,name:fact.rule.name,status:fact.status}));
    return {...v,occurredAt:v.occurredAt.toISOString(),endpoint:assigned.get(v.endpointId)!,risks,packet};
  });
  return {seen,missing,total,page:current,pageSize:size,rows};
}
export type SensitivePage=Awaited<ReturnType<typeof details>>;

export async function GET(req:Request){
  const admin=requireAdminSession(req);
  if(!admin.ok)return admin.response;
  const input=query.safeParse(Object.fromEntries(new URL(req.url).searchParams));
  if(!input.success)return jsonError("请检查时间和筛选条件");
  const age=Date.now()-input.data.at;
  if(age<0 || age>3600000)return jsonError("看板快照已过期，请刷新工作台");
  return Response.json(await details(input.data),{headers:{"Cache-Control":"private, no-store"}});
}
