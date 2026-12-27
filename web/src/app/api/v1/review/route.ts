import {z} from "zod";
import {incidentBody} from "@/lib/incident-access";
import {jsonError,requireAdminSession,requireReadSession} from "@/lib/api-auth";
import {initialDispatch} from "@/lib/incident-scheduler";
import {digestKey,enabled} from "@/lib/review-signals";
import {loadRows,reviewQueue,targetType,type Decision} from "@/lib/review-queue";
import prisma from "@/lib/prisma";
import {randomUUID} from "node:crypto";
import {ipLocation} from "@/lib/ip-location";
import {reviewPage} from "@/lib/review-page";

// Reuse a list only for the same signed-in user navigating a snapshot. Writes always re-read the database.
type Snapshot={username:string;id:string;expires:number;queue:Awaited<ReturnType<typeof reviewQueue>>};
const snapshots=new Map<boolean,Snapshot>();

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams,agent=params.get("agent");
  const paged=!agent&&params.has("page");
  const prior=paged?snapshots.get(auth.isAdmin):undefined;
  let snapshot=prior&&prior.id===params.get("snapshot")&&prior.username===auth.username&&prior.expires>Date.now()?prior:undefined;
  const queue=snapshot?.queue??await reviewQueue(!agent,auth.isAdmin,agent??undefined);
  if(paged&&!snapshot){
    snapshot={username:auth.username,id:randomUUID(),expires:Date.now()+30000,queue};
    snapshots.set(auth.isAdmin,snapshot);
    const token=snapshot.id;
    setTimeout(()=>{if(snapshots.get(auth.isAdmin)?.id===token)snapshots.delete(auth.isAdmin)},30000).unref();
  }
  const page=paged?reviewPage(queue.rows,params):undefined;
  const rows=agent?queue.rows.filter(r=>r.alerts.some(a=>a.agentId===agent)):page?.rows??queue.rows;
  const ssh=rows.filter(r=>r.domain==="host"&&r.origins.length).flatMap(r=>r.alerts.map(a=>a.id));
  if(auth.isAdmin&&ssh.length)await prisma.auditLog.create({data:{actor:auth.username,action:"review.sshSources.read",targetType:"agent",targetId:agent??"overview",detailJson:{alerts:ssh}}});
  const guardConfigured=auth.isAdmin&&!agent&&!!await prisma.guardSite.findFirst({select:{host:true}});
  const ips=new Set(page?.rows.flatMap(r=>r.webSources?.length?r.webSources.map(s=>s.ip):r.origins));
  const locations=page?Object.fromEntries(await Promise.all([...ips].map(async ip=>[ip,await ipLocation(ip)]))):undefined;
  return Response.json({...page,rows,locations,snapshot:snapshot?.id,guardConfigured,active:enabled(),admin:auth.isAdmin,truncated:queue.truncated},
    {headers:{"Cache-Control":"private, no-store"}});
}

const schema=z.object({id:z.string().max(180),revision:z.string().length(64),
  action:z.enum(["confirm","fix","ignore","accept","close","reopen","incident"]),
  note:z.string().trim().min(2).max(240),days:z.union([z.literal(1),z.literal(7),z.literal(30)]).optional()}).strict();

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(!enabled())return jsonError("当前仅供对照",409);
  const body=await incidentBody(req);
  if(!body.ok)return body.response;
  const input=schema.safeParse(body.data).data;
  if(!input)return jsonError("请核对操作并填写处置依据");
  const exception=["accept","ignore"].includes(input.action);
  if(exception&&!input.days)return jsonError("请选择有效期");
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(1868786796, 2)`;
    const at=new Date();
    const r=(await loadRows(tx,+at,input.id.startsWith("version:"),true)).rows.find(r=>r.id===input.id);
    if(!r||r.revision!==input.revision||r.links.length)return jsonError("风险已更新，请刷新后复核",409);
    if(r.facts.length&&input.action!=="incident")return jsonError("请在接口证据中处置原始风险",409);
    if(r.id.startsWith("external:")&&input.action!=="incident")return jsonError("请在第三方告警中核对来源",409);
    const decision:Decision={action:input.action,note:input.note,last:r.last,priority:r.priority};
    if(exception)decision.expires=+at+input.days!*86400000;
    if(input.action==="incident"){
      // Only administrators can see an unassigned cross-asset review.
      const businessId="unassigned:review:"+digestKey(r.id);
      const dispatch=await initialDispatch(tx,businessId,"",[{kind:"review"}],at);
      const previous=await tx.incident.findFirst({where:{businessId},orderBy:{openedAt:"desc"},select:{id:true}});
      const item=await tx.incident.create({data:{...dispatch.fields,businessId,businessName:r.target,owner:"",importance:"一般",
        previousId:previous?.id,openedAt:at,lastSeenAt:at,endedAt:at,
        signals:{create:{kind:"review",sourceId:r.id,fingerprint:r.id,title:r.title,detail:input.note,severity:r.priority===3?"critical":"high",
          openedAt:new Date(r.first),observedAt:new Date(r.last),lastSeenAt:new Date(r.last),endedAt:at,endpoints:[]}}}});
      await dispatch.notify(item);
      decision.incident=item.id;
    }
    await tx.auditLog.create({data:{actor:auth.username,action:"review."+input.action,targetType,targetId:r.id,detailJson:decision}});
    return Response.json({ok:true,id:decision.incident});
  },{timeout:15000});
}
