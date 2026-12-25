import { z } from "zod";
import { jsonError,parseJsonBody,requireAdminSession,requireReadSession,writeAuditLog } from "@/lib/api-auth";
import { mailbox,mailConfig } from "@/lib/incident-mail";
import prisma from "@/lib/prisma";

const input=z.object({
  enabled:z.boolean(),hosts:z.boolean(),risks:z.boolean(),
  recipients:z.array(mailbox).max(10).transform(list=>[...new Set(list)]),
}).strict();

export async function GET(req:Request) {
  const auth=await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const config=await prisma.alertMailConfig.findUniqueOrThrow({where:{id:1}});
  const {enabled,hosts,risks,recipients,revision}=config;
  const failed=await prisma.alertMailDelivery.count({where:{revision,delivery:"failed"}});
  return Response.json({enabled,hosts,risks,recipients:auth.isAdmin?recipients:[],failed,smtpReady:!!mailConfig()},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0]!=="application/json") {
    return jsonError("请从管理控制台操作。",403);
  }
  const body=await parseJsonBody(req);
  if (!body.ok) return body.response;
  const result=input.safeParse(body.data);
  if (!result.success) return jsonError("请检查邮箱格式，最多可填写 10 个邮箱。");
  const {enabled,hosts,risks,recipients}=result.data;
  if (enabled && (!recipients.length || !(hosts || risks))) return jsonError("启用前请填写收件邮箱并选择告警类型。");
  if (enabled && !mailConfig()) return jsonError("请先配置服务器 SMTP 发信通道。");
  await prisma.$transaction(async tx=>{
    const old=await tx.alertMailConfig.findUniqueOrThrow({where:{id:1}});
    if (old.enabled===enabled && old.hosts===hosts && old.risks===risks && old.recipients.join()===recipients.join()) return;
    const config=await tx.alertMailConfig.update({where:{id:1},data:{...result.data,revision:{increment:1}}});
    await tx.alertMailDelivery.updateMany({where:{revision:{lt:config.revision},nextTry:{not:null}},
      data:{delivery:"skipped",nextTry:null}});
  });
  await writeAuditLog({actor:auth.username,action:"alert.mail",targetType:"alertMailConfig",targetId:"1",
    detailJson:{enabled,hosts,risks,recipientCount:recipients.length}});
  return Response.json({ok:true});
}
