import { optionalPagination } from "@/lib/pagination";
import { mailbox, mailConfig } from "@/lib/incident-mail";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import { getAdminCredentials } from "@/lib/auth";
import { hashPassword, incidentBody } from "@/lib/incident-access";
import prisma from "@/lib/prisma";

const schema=z.object({
  accountType:z.enum(["collaborator","viewer"]).default("collaborator"),
  displayName:z.string().trim().max(80).default(""),
  allBusinesses:z.boolean().default(false),
  username:z.string().trim().regex(/^[\p{L}\p{N}_.@-]{1,64}$/u),
  email:mailbox.nullable().optional(),
  password:z.string().min(12).max(256).refine(s=>s.trim().length>=12).optional(),
  role:z.enum(["owner","security","ops","developer"]),
  businessIds:z.array(z.string().min(1).max(100)).max(500),
  enabled:z.boolean(),revision:z.number().int().nonnegative().optional(),
}).refine(m=>(m.allBusinesses ? m.accountType==="viewer" && m.businessIds.length===0 : !m.enabled || m.businessIds.length>0) && (m.revision!==undefined || !!m.password));

export async function GET(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const candidate=params.get("candidates");
  if(candidate) {
    const rows=await prisma.incidentMember.findMany({where:{accountType:"collaborator",enabled:true,businessIds:{has:candidate}},
      select:{id:true,username:true,displayName:true},orderBy:{username:"asc"}});
    return Response.json({rows},{headers:{"Cache-Control":"no-store"}});
  }
  const {range, pagination} = await optionalPagination(params, () => prisma.incidentMember.count());
  const [members,businesses]=await Promise.all([
    prisma.incidentMember.findMany({
      ...range, select:{id:true,accountType:true,displayName:true,allBusinesses:true,mustChangePassword:true,username:true,email:true,role:true,businessIds:true,enabled:true,revision:true},orderBy:{username:"asc"}}),
    prisma.businessSystem.findMany({select:{id:true,name:true},orderBy:{name:"asc"}}),
  ]);
  const counts=await prisma.incident.groupBy({by:["assigneeMemberId"],where:{assigneeMemberId:{in:members.map(m=>m.id)},stage:{not:"closed"}},_count:true});
  const audit=await prisma.auditLog.findMany({where:{OR:[{targetType:{in:["member_session","incident_member"]}},
    {action:{in:["access.denied","incidents.assign","incidents.submitReview","incidents.returnReview","incidents.suggestFalse"]}}]},
    select:{action:true,actor:true,targetId:true,createdAt:true},orderBy:{createdAt:"desc"},take:30});
  return Response.json({members:members.map(m=>({...m,open:counts.find(c=>c.assigneeMemberId===m.id)?._count??0})),audit,businesses,pagination,mailEnabled:!!mailConfig(),adminEmailSet:mailbox.safeParse(process.env.OCULA_ADMIN_EMAIL).success},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const body=await incidentBody(req);
  if (!body.ok) return body.response;
  const parsed=schema.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查账号、邮箱、角色、业务范围和密码（至少 12 位）");
  const {username,password,email,role,businessIds,enabled,revision,accountType,allBusinesses,displayName}=parsed.data;
  if (username===getAdminCredentials().username || username==="系统") return jsonError("此账号名已保留");
  const passwordHash=password ? await hashPassword(password) : undefined;
  try {
    return await prisma.$transaction(async tx=>{
      if (await tx.businessSystem.count({where:{id:{in:businessIds}}})!==businessIds.length) return jsonError("业务不存在或重复");
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(1868786796, 2)`;
      const data={role,businessIds,enabled,accountType,allBusinesses,displayName,...(passwordHash && {mustChangePassword:true})};
      if (revision===undefined && passwordHash) {
        await tx.incidentMember.create({data:{username,email,passwordHash,...data}});
      } else {
        const updated=await tx.incidentMember.updateMany({where:{username,revision},data:{...data,email,passwordHash,revision:{increment:1}}});
        if (!updated.count) return jsonError("账号已变更，请刷新",409);
        const member=await tx.incidentMember.findUniqueOrThrow({where:{username},select:{id:true}});
        const allowed=enabled && accountType==="collaborator"?businessIds:[];
        await tx.businessSystem.updateMany({where:{defaultAssigneeId:member.id,id:{notIn:allowed}},data:{defaultAssigneeId:null}});
        const lost={assigneeMemberId:member.id,businessId:{notIn:allowed},stage:{not:"closed"}};
        const cases=await tx.incident.findMany({where:lost,select:{id:true}});
        if(cases.length){
          const now=new Date();
          await tx.incident.updateMany({where:lost,data:{assignee:null,assigneeMemberId:null,stage:"pending",
            revision:{increment:1},dueAt:new Date(+now+900000),escalatedAt:null,watchAt:null,verifiedAt:null,recovery:null}});
          await tx.incidentActivity.createMany({data:cases.map(c=>({incidentId:c.id,at:now,actor:auth.username,action:"unassign",
            recipients:[auth.username],body:"处理人授权已收回，等待重新分派"}))});
        }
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
