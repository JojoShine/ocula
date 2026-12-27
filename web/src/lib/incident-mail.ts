import {enabled} from "./review-signals";
import {securitySignal} from "./review";
import { discovery } from "./log-discovery";
import { createTransport } from "nodemailer";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { getAdminCredentials } from "./auth";
import { actions, samplingOnly } from "./incident-workflow";
import prisma from "./prisma";

export const mailbox=z.string().trim().max(254).email();
const settings=z.object({
  SMTP_HOST:z.string().trim().regex(/^[a-zA-Z0-9.-]{1,253}$/),
  SMTP_PORT:z.coerce.number().int().min(1).max(65535).default(465),
  SMTP_SECURE:z.enum(["true","false"]).optional(),
  SMTP_USER:z.string().optional(),SMTP_PASSWORD:z.string().optional(),
  SMTP_FROM_EMAIL:mailbox,SMTP_FROM_NAME:z.string().max(100).regex(/^[^\r\n]*$/).default("Ocula"),
});
export function mailConfig(env:Record<string,string|undefined>=process.env) {
  const parsed=settings.safeParse(env);
  if (!parsed.success) return null;
  const e=parsed.data;
  if (!!e.SMTP_USER!==!!e.SMTP_PASSWORD) return null;
  const secure=e.SMTP_SECURE===undefined?e.SMTP_PORT===465:e.SMTP_SECURE==="true";
  return {host:e.SMTP_HOST,port:e.SMTP_PORT,secure,requireTLS:!secure,
    auth:e.SMTP_USER && e.SMTP_PASSWORD?{user:e.SMTP_USER,pass:e.SMTP_PASSWORD}:undefined,
    from:{name:e.SMTP_FROM_NAME,address:e.SMTP_FROM_EMAIL}};
}

type Address={username:string;email?:string|null};
export function mailRecipients(names:string[],admin:Address,members:Address[]) {
  const addresses=new Map<string,string>();
  for(const m of [admin,...members]) {
    const parsed=mailbox.safeParse(m.email);
    if (parsed.success && names.includes(m.username)) addresses.set(m.username,parsed.data);
  }
  return addresses;
}

export async function addressesFor(tx:Prisma.TransactionClient,businessId:string,names:string[]) {
  const members=await tx.incidentMember.findMany({
    where:{enabled:true,accountType:"collaborator",username:{in:names},businessIds:{has:businessId},email:{not:null}},
    select:{username:true,email:true},
  });
  return mailRecipients(names,{username:getAdminCredentials().username,email:process.env.OCULA_ADMIN_EMAIL},members);
}

// Match actual deliveries for this mailbox, including the host channel's grace period and retries.
async function hostMailCoverage(to:string|undefined,sources:string[]) {
  const covered=new Set<string>();
  if (!to || !sources.length) return covered;
  const config=await prisma.alertMailConfig.findUnique({where:{id:1}});
  if (!config?.enabled || !config.hosts) return covered;
  const slot=config.recipients.findIndex(address=>address.toLowerCase()===to.toLowerCase())+1;
  if (!slot) return covered;
  const rows=await prisma.alertMailDelivery.findMany({
    where:{revision:config.revision,slot,sourceId:{in:sources},delivery:{not:"failed"}},
    select:{kind:true,sourceId:true}});
  for (const row of rows) covered.add(row.kind+":"+row.sourceId);
  return covered;
}

export async function flushMail() {
  const config=mailConfig();
  if (!config) return;
  const now=new Date();
  const due=await prisma.incidentEmail.findMany({where:{nextTry:{lte:now}},orderBy:[{nextTry:"asc"},{activityId:"asc"}],
    select:{recipient:true,activityId:true},take:500});
  if (!due.length) return;
  const {from,...options}=config;
  const transport=createTransport({...options,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,
    disableFileAccess:true,disableUrlAccess:true});
  try {
    for (const recipient of new Set(due.map(r=>r.recipient))) {
      const ids=due.filter(r=>r.recipient===recipient).map(r=>r.activityId);
      const lease=new Date(Date.now()+120000);
      const claimed=await prisma.incidentEmail.updateManyAndReturn({
        where:{recipient,activityId:{in:ids},nextTry:{lte:now}},data:{attempts:{increment:1},nextTry:lease}});
      if (!claimed.length) continue;
      const finish=(activityIds:string[],delivery:string,nextTry:Date|null=null)=>prisma.incidentEmail.updateMany({
        where:{recipient,activityId:{in:activityIds},nextTry:lease},data:{delivery,nextTry}});

      // Check both assignment and business access again after the lease, before combining messages.
      const slot=/^@review\/(hosts|risks)\/(\d+)\/(\d+)$/.exec(recipient);
      const cfg=slot?await prisma.alertMailConfig.findUnique({where:{id:1}}):null;
      const configured=slot&&cfg?.enabled&&cfg.revision===Number(slot[2])&&(slot[1]==="hosts"?cfg.hosts:cfg.risks)
        ?cfg.recipients[Number(slot[3])]:undefined;
      const admin=recipient===getAdminCredentials().username;
      const member=admin||slot?null:await prisma.incidentMember.findFirst({
        where:{username:recipient,enabled:true,accountType:"collaborator"},select:{id:true,email:true,businessIds:true}});
      const to=mailbox.safeParse(configured??(admin?process.env.OCULA_ADMIN_EMAIL:member?.email)).data;
      const rows=to && (admin||member||configured)?await prisma.incidentActivity.findMany({
        where:{id:{in:claimed.map(r=>r.activityId)},...(member&&{incident:{
          assignee:recipient,assigneeMemberId:member.id,businessId:{in:member.businessIds}}})},
        select:{id:true,action:true,incidentId:true,incident:{select:{businessName:true,endedAt:true,
          signals:{select:{kind:true,sourceId:true,fingerprint:true,severity:true}}}}},orderBy:{at:"asc"}}):[];

      const sources=rows.flatMap(r=>r.incident.signals.filter(s=>s.kind==="host").map(s=>s.sourceId));
      const covered=await hostMailCoverage(to,sources);
      const send=rows.filter(({action,incident:{signals,endedAt}})=>{
        if (samplingOnly(action,signals)) return false;
        if(enabled()&&signals.length&&signals.every(securitySignal))
          return ["create","attached"].includes(action)&&signals.some(s=>s.severity==="critical");
        if(slot)return false;
        let kind:string;
        if (action==="create" || action==="attached") kind="host";
        else if (action==="inactive" || (action==="escalate" && endedAt)) kind="recovery";
        else return true;
        return !signals.length || signals.some(s=>s.kind!=="host" || (!s.fingerprint.endsWith(":stale") && !covered.has(kind+":"+s.sourceId)));
      });
      const sentIds=send.map(r=>r.id);
      await finish(claimed.filter(r=>!sentIds.includes(r.activityId)).map(r=>r.activityId),"skipped");
      if (!to || !send.length) continue;
      const lines=send.map(r=>[r.incident.businessName.replace(/[\r\n]/g," "),actions[r.action]].join(" · "));
      const subject="Ocula · "+(lines.length===1?lines[0]:"事件动态 · "+lines.length+" 条");
      const text=send.map((r,i)=>lines[i]+" · 事件编号 "+r.incidentId).join("\n")+"\n请登录 Ocula，在「我的通知」查看详情。";
      try {
        await transport.sendMail({from,to,subject,text});
      } catch {
        for (const attempts of new Set(claimed.map(r=>r.attempts))) {
          const retry=claimed.filter(r=>r.attempts===attempts&&sentIds.includes(r.activityId)).map(r=>r.activityId);
          if (attempts>=5) await finish(retry,"failed");
          else await finish(retry,"retry",new Date(Date.now()+60000*2**(attempts-1)));
        }
        continue;
      }
      await finish(sentIds,"sent");
    }
  } finally {transport.close();}
}

// One digest per node. Acknowledging the changes clears outstanding delivery.
export async function flushDiscoveryMail() {
  const config=mailConfig();
  const to=mailbox.safeParse(process.env.OCULA_ADMIN_EMAIL).data;
  if (!config || !to) return;
  const rows=await prisma.agentNode.findMany({
    where:{status:"active",logDiscovery:{path:["mailAt"],lte:Date.now()}},
    select:{id:true,name:true,logDiscovery:true},take:10,
  });
  if (!rows.length) return;
  const {from,...options}=config;
  const transport=createTransport({...options,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,
    disableFileAccess:true,disableUrlAccess:true});
  try {
    for(const row of rows) {
      const view=discovery.safeParse(row.logDiscovery).data;
      if (!view?.mailAt || !view.changes.length || !row.logDiscovery) continue;
      const attempts=(view.attempts??0)+1;
      const lease={...view,attempts,mailAt:Date.now()+120000};
      const claimed=await prisma.agentNode.updateMany({
        where:{id:row.id,status:"active",logDiscovery:{equals:row.logDiscovery}},data:{logDiscovery:lease},
      });
      if (!claimed.count) continue;
      const {at,services,candidates,changes}=view;
      let retry={};
      try {
        await transport.sendMail({from,to,subject:"Ocula · 日志源变化提醒",
          text:[row.name+" 有 "+changes.length+" 项服务或日志路径变化。","请登录 Ocula，在「Agent 管理 → 日志源」查看并确认。"].join("\n")});
      } catch {
        if (attempts<5) retry={attempts,mailAt:Date.now()+60000*2**(attempts-1)};
        else console.warn("[ocula] log discovery email delivery failed");
      }
      await prisma.agentNode.updateMany({where:{id:row.id,logDiscovery:{equals:lease}},
        data:{logDiscovery:{at,services,candidates,changes,...retry}}});
    }
  } finally {transport.close();}
}
