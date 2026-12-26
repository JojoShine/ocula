import {healthEndpoint} from "@/lib/endpoint-kind";
import {z} from "zod";
import {jsonError,requireReadSession} from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import {assignEndpoint,businessRule} from "@/lib/business";
import {windowMs} from "@/lib/business-health";
import {visitEvidence} from "@/lib/visit-evidence";

const query=z.object({
  at:z.coerce.number().int().positive(),
  page:z.coerce.number().int().min(1).max(100000).default(1),
  auth:z.enum(["all","seen","missing"]).default("all"),
});
const size=10;

async function details({at,page,auth}:z.infer<typeof query>) {
  const window={trafficClass:{not:"health"},occurredAt:{gt:new Date(at-windowMs),lte:new Date(at)},sensitive:{gt:0}};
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
    if(healthEndpoint(ep))continue;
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
  const rows=(await visitEvidence(visits)).map(v=>({...v,endpoint:assigned.get(v.endpointId)!}));
  return {seen,missing,total,page:current,pageSize:size,rows};
}
export type SensitivePage=Awaited<ReturnType<typeof details>>;

export async function GET(req:Request){
  const admin=await requireReadSession(req);
  if(!admin.ok)return admin.response;
  const input=query.safeParse(Object.fromEntries(new URL(req.url).searchParams));
  if(!input.success)return jsonError("请检查时间和筛选条件");
  const age=Date.now()-input.data.at;
  if(age<0 || age>3600000)return jsonError("看板快照已过期，请刷新工作台");
  return Response.json(await details(input.data),{headers:{"Cache-Control":"private, no-store"}});
}
