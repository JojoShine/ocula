import { optionalPagination } from "@/lib/pagination";
import { mailbox, mailConfig } from "@/lib/incident-mail";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import { getAdminCredentials } from "@/lib/auth";
import { hashPassword, incidentBody } from "@/lib/incident-access";
import prisma from "@/lib/prisma";

const schema=z.object({
  username:z.string().trim().regex(/^[\p{L}\p{N}_.@-]{1,64}$/u),
  email:mailbox.nullable().optional(),
  password:z.string().min(12).max(256).refine(s=>s.trim().length>=12).optional(),
  role:z.enum(["owner","security","ops","developer"]),
  businessIds:z.array(z.string().min(1).max(100)).max(500),
  enabled:z.boolean(),revision:z.number().int().nonnegative().optional(),
}).refine(m=>(!m.enabled || m.businessIds.length>0) && (m.revision!==undefined || !!m.password));

export async function GET(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const {range, pagination} = await optionalPagination(params, () => prisma.incidentMember.count());
  const [members,businesses]=await Promise.all([
    prisma.incidentMember.findMany({
      ...range, select:{username:true,email:true,role:true,businessIds:true,enabled:true,revision:true},orderBy:{username:"asc"}}),
    prisma.businessSystem.findMany({select:{id:true,name:true},orderBy:{name:"asc"}}),
  ]);
  return Response.json({members,businesses,pagination,mailEnabled:!!mailConfig(),adminEmailSet:mailbox.safeParse(process.env.OCULA_ADMIN_EMAIL).success},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const body=await incidentBody(req);
  if (!body.ok) return body.response;
  const parsed=schema.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查账号、邮箱、角色、业务范围和密码（至少 12 位）");
  const {username,password,email,role,businessIds,enabled,revision}=parsed.data;
  if (username===getAdminCredentials().username || username==="系统") return jsonError("此账号名已保留");
  const passwordHash=password ? await hashPassword(password) : undefined;
  try {
    return await prisma.$transaction(async tx=>{
      if (await tx.businessSystem.count({where:{id:{in:businessIds}}})!==businessIds.length) return jsonError("业务不存在或重复");
      const data={role,businessIds,enabled};
      if (revision===undefined && passwordHash) {
        await tx.incidentMember.create({data:{username,email,passwordHash,...data}});
      } else {
        const updated=await tx.incidentMember.updateMany({where:{username,revision},data:{...data,email,passwordHash,revision:{increment:1}}});
        if (!updated.count) return jsonError("账号已变更，请刷新",409);
      }
      await tx.auditLog.create({data:{actor:auth.username,action:revision===undefined?"member.create":"member.update",
        targetType:"incident_member",targetId:username,detailJson:{...data,passwordChanged:!!passwordHash}}});
      return Response.json({ok:true});
    });
  } catch(e) {
    if (e instanceof Prisma.PrismaClientKnownRequestError && e.code==="P2002") return jsonError("账号名已存在",409);
    throw e;
  }
}
