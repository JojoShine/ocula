import { discovery } from "./log-discovery";
import { createTransport } from "nodemailer";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { getAdminCredentials } from "./auth";
import { actions } from "./incident-workflow";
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

export async function flushMail() {
  const config=mailConfig();
  if (!config) return;
  const now=new Date();
  const rows=await prisma.incidentEmail.findMany({where:{nextTry:{lte:now}},orderBy:{nextTry:"asc"},take:10,
    include:{activity:{select:{action:true,incidentId:true,incident:{select:{businessName:true,businessId:true}}}}}});
  if (!rows.length) return;
  const {from,...options}=config;
  const transport=createTransport({...options,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,
    disableFileAccess:true,disableUrlAccess:true});
  try {
    for (const {recipient,activityId,activity,attempts} of rows) {
      const key={recipient,activityId,attempts};
      const lease=await prisma.incidentEmail.updateMany({where:{...key,nextTry:{lte:now}},
        data:{attempts:{increment:1},nextTry:new Date(Date.now()+120000)}});
      if (!lease.count) continue;
      // Recheck authorization after claiming the job. No addresses or credentials are stored in the queue.
      const {businessName,businessId}=activity.incident;
      const assigned=recipient===getAdminCredentials().username || await prisma.incident.count({
        where:{id:activity.incidentId,assignee:recipient,assigneeMemberId:{not:null}}});
      const to=assigned && (await addressesFor(prisma,businessId,[recipient])).get(recipient);
      let delivery="skipped";
      if (to) {
        const subject=["Ocula",businessName.replace(/[\r\n]/g," "),actions[activity.action]].join(" · ");
        try {
          await transport.sendMail({from,to,subject,text:[subject,"事件编号 "+activity.incidentId,"请登录 Ocula，在「我的通知」查看详情。"].join("\n")});
          delivery="sent";
        } catch {
          // SMTP errors can contain addresses and credentials. Report only the delivery state.
          delivery=attempts<4?"retry":"failed";
        }
      }
      await prisma.incidentEmail.updateMany({where:{...key,attempts:attempts+1},
        data:{delivery,nextTry:delivery==="retry"?new Date(Date.now()+60000*2**attempts):null}});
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
