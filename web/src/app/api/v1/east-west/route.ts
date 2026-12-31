import {z} from "zod";
import {jsonError,parseJsonBody,requireAdminSession,requireReadSession} from "@/lib/api-auth";
import {eastWestPage,eastWestSnapshot,type Snapshot} from "@/lib/east-west";
import {activeMarks,peerInfo} from "@/lib/traffic-marks";
import {egressScope} from "@/lib/egress-scope";
import {day} from "@/lib/baseline-rules";
import prisma from "@/lib/prisma";

const query=z.object({
  view:z.enum(["overview","graph","links","alerts","policy","coverage"]).default("overview"),
  filter:z.enum(["all","new","cross","gateway","internal","unbound","deviation","fanout","allow","review","deny"]).default("all"),
  days:z.enum(["1","7"]).default("1"),page:z.coerce.number().int().min(1).max(100000).default(1),
  edge:z.string().max(400).default(""),q:z.string().trim().max(96).default(""),
  refresh:z.enum(["1"]).optional(),
});
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
const cache=new Map<number,{at:number;value:Promise<Snapshot>}>();
async function snapshot(days:1|7,refresh:boolean){
  const prior=cache.get(days);
  if(prior&&Date.now()-prior.at<(refresh?3000:60000))return prior.value;
  const entry={at:Date.now(),value:eastWestSnapshot(prisma,days)};
  cache.set(days,entry);
  try{return await entry.value;}
  catch(error){if(cache.get(days)===entry)cache.delete(days);throw error;}
}
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=query.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!params)return jsonError("无效的东西向流量筛选条件",400);
  const data=await snapshot(params.days==="7"?7:1,!!params.refresh);
  const policies=await prisma.eastWestPolicy.findMany({where:{agentId:{in:data.nodes.map(n=>n.id)}}});
  return send(eastWestPage(data,policies,params));
}

const command=z.object({
  agentId:z.string().min(1).max(128),subject:z.string().min(1).max(128),
  revision:z.number().int().min(0).max(2147483646),decision:z.enum(["allow","review","deny"]),
  note:z.string().trim().min(1).max(240),
}).strict();
export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))
    return jsonError("请从控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const input=command.safeParse(body.data).data;
  if(!input)return jsonError("请核对通信关系、策略和处置依据",400);
  const {agentId,subject,revision,decision,note}=input;
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(48151728)`;
    const where={agentId_subject:{agentId,subject}};
    const old=await tx.eastWestPolicy.findUnique({where});
    if((old?.revision??0)!==revision)return jsonError("策略已更新，请刷新后重试",409);
    const r=await tx.egressSample.findFirst({where:{...(await egressScope(tx)).samples,agentId,subject,
      at:{gte:new Date(Date.now()-7*day),lte:new Date()}},orderBy:{at:"desc"}});
    if(!r||!await tx.agentNode.count({where:{id:agentId,status:"active",mode:"unified"}})||
      !peerInfo(await activeMarks(tx,agentId),r).internal)return jsonError("当前内网通信关系已失效",409);
    const saved=await tx.eastWestPolicy.upsert({where,create:{agentId,subject,decision,note},
      update:{decision,note,revision:{increment:1}}});
    await tx.auditLog.create({data:{actor:auth.username,action:"east_west.policy",targetType:"east_west",
      targetId:agentId,detailJson:{subject,previous:old?.decision??"review",decision,note,revision:saved.revision}}});
    return send({ok:true,revision:saved.revision});
  });
}
