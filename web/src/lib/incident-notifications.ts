import { addressesFor, mailConfig } from "./incident-mail";
import type { Incident, Prisma } from "@prisma/client";
import { getAdminCredentials } from "./auth";
import { actions, incidentLink, webhookBody } from "./incident-workflow";
import prisma from "./prisma";

export function team(tx:Prisma.TransactionClient,businessId:string) {
  return tx.incidentMember.findMany({
    where:{enabled:true,businessIds:{has:businessId}},select:{username:true,role:true},orderBy:{username:"asc"},
  });
}

export async function record(tx:Prisma.TransactionClient,item:Pick<Incident,"id"|"owner"|"assignee"|"businessId">,
  action:string,body:string,at:Date,actor="系统",extra:string[]=[]) {
  const recipients=new Set([getAdminCredentials().username,...extra]);
  if (item.assignee) recipients.add(item.assignee);
  if (item.owner) recipients.add(item.owner);
  recipients.delete(actor);
  const notify=action!=="note" && !!process.env.OCULA_INCIDENT_WEBHOOK;
  const emails=mailConfig()?await addressesFor(tx,item.businessId,[...recipients]):new Map<string,string>();
  return tx.incidentActivity.create({data:{incidentId:item.id,action,body,at,actor,recipients:[...recipients],
    ...(emails.size && {emails:{create:[...emails.keys()].map(recipient=>({recipient,nextTry:at}))}}),
    ...(notify && {delivery:"pending",nextTry:at})}});
}

async function deliver(kind:string,message:string) {
  const url=new URL(process.env.OCULA_INCIDENT_WEBHOOK!);
  if (url.protocol!=="https:" || !["wecom","dingtalk","feishu"].includes(kind)) return false;
  const res=await fetch(url,{method:"POST",redirect:"error",signal:AbortSignal.timeout(5000),
    headers:{"Content-Type":"application/json"},body:JSON.stringify(webhookBody(kind,message))});
  if (!res.ok) return false;
  const result:unknown=await res.json();
  return !!result && typeof result==="object" &&
    (kind==="feishu" ? "code" in result && result.code===0 : "errcode" in result && result.errcode===0);
}

export async function flushNotifications() {
  if (!process.env.OCULA_INCIDENT_WEBHOOK) return;
  const now=new Date();
  const rows=await prisma.incidentActivity.findMany({where:{nextTry:{lte:now}},take:20,orderBy:{nextTry:"asc"},
    select:{id:true,incidentId:true,action:true,attempts:true,incident:{select:{businessName:true}}}});
  await Promise.all(rows.map(async row=>{
    // Lease before network I/O so another scheduler can recover after a crash.
    const lease=await prisma.incidentActivity.updateMany({where:{id:row.id,nextTry:{lte:now},attempts:row.attempts},
      data:{nextTry:new Date(+now+60000),attempts:{increment:1}}});
    if (!lease.count) return;
    const summary=["Ocula",row.incident.businessName,actions[row.action],row.incidentId].join(" · ");
    const link=incidentLink(process.env.OCULA_CONSOLE_URL,row.incidentId);
    const message=link ? summary+"\n查看事件 "+link : summary;
    // URLs contain robot tokens. Persist delivery state without logging transport errors or response bodies.
    const sent=await deliver(process.env.OCULA_INCIDENT_CHANNEL??"wecom",message).catch(()=>false);
    const retry=!sent && row.attempts<4;
    await prisma.incidentActivity.updateMany({where:{id:row.id,attempts:row.attempts+1},
      data:{delivery:sent?"sent":retry?"retry":"failed",nextTry:retry?new Date(+now+60000*2**row.attempts):null}});
  }));
}
