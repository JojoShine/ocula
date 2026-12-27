import {z} from "zod";
import {allowed,associate,entry,metric} from "./log-evidence";
import {serviceLabels,logLabels} from "./host-security";
import {encryptRawPayload,decryptRawPayload,type EncryptedBlob} from "./ephemeral-vault";
import {jsonError} from "./api-auth";
import prisma from "./prisma";

const id=z.string().min(1).max(100);
const capture=z.object({
  alertId:id,metric,first:entry,latest:entry,
  counts:z.array(z.object({at:z.number().int().positive().safe(),hits:z.number().int().positive().max(1_000_000)}).strict())
    .min(1).max(12).refine(rows=>rows.every((r,i)=>!i||r.at>rows[i-1].at)),
}).strict();
export const archiveQuery=z.object({agentId:id,archive:z.enum(["security","service"]),alertId:id.optional()}).strict();
const ttl=24*3600_000;
const secret=()=>process.env.OCULA_VAULT_KEY||process.env.OCULA_SESSION_SECRET;
const key=(alertId:string,slot:string)=>"host-log:"+alertId+":"+slot+":"+secret();

export async function saveCapture(agentId:string,body:unknown){
  const parsed=capture.safeParse(body);
  if(!parsed.success)return jsonError("日志证据格式错误",400);
  if(!secret())return jsonError("未配置证据密钥",503);
  const {alertId,metric,counts,first,latest}=parsed.data;
  const now=Date.now(),start=counts[0].at,end=counts[counts.length-1].at;
  if(start<now-360000||end>now+60000)return jsonError("请核对节点时间",409);
  return prisma.$transaction(async tx=>{
    // Serialize retries for this episode, also checking ownership and current authorization.
    const [node]=await tx.$queryRaw<{policy:unknown}[]>`
      SELECT n."collectionPolicy" AS policy FROM "HostAlert" h JOIN "AgentNode" n ON h."agentId"=n.id
      WHERE h.id=${alertId} AND h.metric=${metric} AND h."resolvedAt" IS NULL AND h."agentId"=${agentId}
        AND n.status='active' AND n.mode='unified' AND n."statsJson"->'logEvidence'='true'::jsonb
      FOR UPDATE OF h`;
    if(!node||!allowed(node.policy,metric))return jsonError("告警已结束或来源未授权",403);
    const prior=await tx.hostLogEvidence.findFirst({where:{alertId,slot:{not:"sources"}},orderBy:[{sampledAt:"desc"},{hits:"desc"}],
      select:{sampledAt:true,hits:true}});
    const delta=counts.reduce((n,c)=>n+(!prior||c.at>+prior.sampledAt?c.hits:0),0);
    if(!delta)return Response.json({ok:true});
    const routes=await prismaRoutes(tx,agentId);
    function snapshot(slot:string,at:number,item:z.infer<typeof entry>,hits:number){
      const requestBody=JSON.stringify({...item,routes:associate(item,metric,routes)});
      const sealed=encryptRawPayload({requestBody},key(alertId,slot));
      return {alertId,slot,sampledAt:new Date(at),expiresAt:new Date(Math.min(at,now)+ttl),hits,sealed:{...sealed}};
    }
    if(!prior)await tx.hostLogEvidence.create({data:snapshot("first",start,first,1)});
    if(prior||delta>1){
      const data=snapshot("latest",end,latest,(prior?.hits??0)+delta);
      await tx.hostLogEvidence.upsert({where:{alertId_slot:{alertId,slot:"latest"}},create:data,update:data});
    }
    return Response.json({ok:true});
  });
}

function prismaRoutes(tx:Pick<typeof prisma,"proxyRoute">,agentId:string){
  return tx.proxyRoute.findMany({where:{agentId},select:{port:true,host:true,publicPrefix:true,business:{select:{name:true}}}});
}

export async function readCapture(actor:string,query:z.infer<typeof archiveQuery>){
  const {agentId,archive,alertId}=query;
  const agent=await prisma.agentNode.findFirst({where:{id:agentId,status:"active",mode:"unified"},
    select:{collectionPolicy:true,statsJson:true}});
  if(!agent||!z.object({logEvidence:z.literal(true)}).safeParse(agent.statsJson).success)
    return jsonError("节点未授权查看日志",403);
  const keys=archive==="service"?Object.keys(serviceLabels):["sshFailures",...Object.keys(logLabels)];
  const active={expiresAt:{gt:new Date()}};
  const scope={agentId,metric:{in:keys.filter(k=>allowed(agent.collectionPolicy,k))},logEvidence:{some:active}};
  const options=await prisma.hostAlert.findMany({where:scope,orderBy:{lastSeenAt:"desc"},take:100,
    select:{id:true,metric:true,openedAt:true,resolvedAt:true}});
  const target=alertId??options[0]?.id;
  const reply=(records:unknown[])=>Response.json({options,records},{headers:{"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff"}});
  if(!target)return reply([]);
  const rows=await prisma.hostLogEvidence.findMany({where:{alertId:target,alert:scope,...active},orderBy:{slot:"asc"}});
  if(!rows.length)return reply([]);
  if(!secret())return jsonError("未配置证据密钥",503);
  await prisma.auditLog.create({data:{actor,action:"agent.logArchive.read",targetType:"agent",targetId:agentId,detailJson:{alertId:target,archive}}});
  try{
    const sources=rows.find(row=>row.slot==="sources");
    const distribution=sources?JSON.parse(decryptRawPayload(sources.sealed as unknown as EncryptedBlob,key(target,"sources")).requestBody!):undefined;
    const items=rows.filter(r=>r.slot!=="sources").map(row=>{
      const raw=decryptRawPayload(row.sealed as unknown as EncryptedBlob,key(target,row.slot));
      return {...JSON.parse(raw.requestBody!),slot:row.slot,sampledAt:row.sampledAt,expiresAt:row.expiresAt};
    });
    return reply([{alertId:target,hits:Math.max(...rows.filter(r=>r.slot!=="sources").map(r=>r.hits),0),items,distribution}]);
  }catch{return jsonError("证据解密失败，请核对密钥",409);}
}

const distributionSchema=z.array(z.object({ip:z.string().ip(),account:z.string().regex(/^[a-zA-Z0-9_.@-]{1,64}$/),
  count:z.number().int().positive(),success:z.boolean()}).strict()).min(1).max(20);

// Replace a rolling window, never add overlapping heartbeat counters.
export async function saveDistribution(tx:Pick<typeof prisma,"hostLogEvidence">,alertId:string,at:Date,input:unknown,total?:number){
  const rows=distributionSchema.safeParse(input).data;
  if(!secret()||!total||!rows||rows.reduce((n,r)=>n+r.count,0)>total)return;
  const slot="sources";
  const data={alertId,slot,sampledAt:at,expiresAt:new Date(+at+ttl),hits:total,
    sealed:{...encryptRawPayload({requestBody:JSON.stringify({at,total,rows})},key(alertId,slot))}};
  await tx.hostLogEvidence.upsert({where:{alertId_slot:{alertId,slot}},create:data,update:data});
}

export function sshDistribution(alertId:string,sealed:unknown){
  if(!secret())return;
  try{
    const raw=decryptRawPayload(sealed as EncryptedBlob,key(alertId,"sources"));
    return distributionSchema.safeParse(JSON.parse(raw.requestBody!).rows).data;
  }catch{return}
}
