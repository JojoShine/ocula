import {enabled} from "./review-signals";
import {securitySignal} from "./review";
import { addressesFor, mailConfig } from "./incident-mail";
import type { Incident, Prisma } from "@prisma/client";
import { getAdminCredentials } from "./auth";
import { incidentLink, samplingOnly, webhookBody } from "./incident-workflow";
import prisma from "./prisma";

export function team(tx:Prisma.TransactionClient,businessId:string) {
  return tx.incidentMember.findMany({
    where:{enabled:true,accountType:"collaborator",businessIds:{has:businessId}},select:{id:true,username:true,role:true},orderBy:{username:"asc"},
  });
}

export async function record(tx:Prisma.TransactionClient,item:Pick<Incident,"id"|"owner"|"assignee"|"businessId">,
  action:string,body:string,at:Date,actor="系统",inAppOnly=false) {
  const recipients=new Set([getAdminCredentials().username]);
  if (item.assignee) recipients.add(item.assignee);

  recipients.delete(actor);
  let channel="";
  if(enabled()&&!inAppOnly){
    const signals=await tx.incidentSignal.findMany({where:{incidentId:item.id},select:{kind:true,fingerprint:true,severity:true}});
    if(signals.length&&signals.every(securitySignal)){
      inAppOnly=!(["create","attached"].includes(action)&&signals.some(s=>s.severity==="critical"));
      if(!inAppOnly)channel=signals.every(s=>s.kind==="host")?"hosts":"risks";
    }
  }
  const notify=!inAppOnly && action!=="note" && !!process.env.OCULA_INCIDENT_WEBHOOK;
  const emails=!inAppOnly && mailConfig()?await addressesFor(tx,item.businessId,[...recipients]):new Map<string,string>();
  if(channel&&mailConfig()){
    const cfg=await tx.alertMailConfig.findUnique({where:{id:1}});
    if(cfg?.enabled&&(channel==="hosts"?cfg.hosts:cfg.risks)){
      const seen=new Set([...emails.values()].map(a=>a.toLowerCase()));
      cfg.recipients.forEach((address,i)=>{
        if(!seen.has(address.toLowerCase()))emails.set("@review/"+channel+"/"+cfg.revision+"/"+i,address);
        seen.add(address.toLowerCase());
      });
    }
  }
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
    select:{id:true,incidentId:true,action:true,attempts:true,incident:{select:{signals:{select:{kind:true,fingerprint:true}}}}}});
  await Promise.all(rows.map(async row=>{
    // Lease before network I/O so another scheduler can recover after a crash.
    const lease=await prisma.incidentActivity.updateMany({where:{id:row.id,nextTry:{lte:now},attempts:row.attempts},
      data:{nextTry:new Date(+now+60000),attempts:{increment:1}}});
    if (!lease.count) return;
    if (samplingOnly(row.action,row.incident.signals)) {
      await prisma.incidentActivity.updateMany({where:{id:row.id,attempts:row.attempts+1},data:{delivery:"skipped",nextTry:null}});
      return;
    }
    const summary="Ocula · 事件进展已更新，请登录控制台查看";
    const link=incidentLink(process.env.OCULA_CONSOLE_URL,row.incidentId).split("#")[0];
    const message=link ? summary+"\n查看事件 "+link : summary;
    // URLs contain robot tokens. Persist delivery state without logging transport errors or response bodies.
    const sent=await deliver(process.env.OCULA_INCIDENT_CHANNEL??"wecom",message).catch(()=>false);
    const retry=!sent && row.attempts<4;
    await prisma.incidentActivity.updateMany({where:{id:row.id,attempts:row.attempts+1},
      data:{delivery:sent?"sent":retry?"retry":"failed",nextTry:retry?new Date(+now+60000*2**row.attempts):null}});
  }));
}
