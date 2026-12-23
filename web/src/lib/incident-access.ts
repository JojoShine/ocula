import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import type { Prisma } from "@prisma/client";
import { getSessionFromRequest, jsonError, parseJsonBody,writeAuditLog } from "./api-auth";
import { getAdminCredentials } from "./auth";
import { roles } from "./incident-workflow";
import prisma from "./prisma";

const derive=promisify<string,string,number,Buffer>(scrypt);
export async function hashPassword(password:string,salt=randomBytes(16).toString("hex")) {
  const key=await derive(password,salt,64);
  return salt+":"+key.toString("hex");
}

function accountRole(member:{role:string;accountType:string;mustChangePassword:boolean}) {
  if(!Object.hasOwn(roles,member.role)||!["viewer","collaborator"].includes(member.accountType))return null;
  return member.mustChangePassword?"reset":member.accountType==="viewer"?"viewer":member.role;
}

export async function memberLogin(username:string,password:string) {
  if (username===getAdminCredentials().username) return null;
  const member=await prisma.incidentMember.findUnique({where:{username}});
  const hash=await hashPassword(password,member?.passwordHash.split(":")[0]);
  const role=member && accountRole(member);
  if (!member?.enabled || !role || !/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(member.passwordHash) ||
      !timingSafeEqual(Buffer.from(hash),Buffer.from(member.passwordHash))) return null;
  return {memberId:member.id,revision:member.revision,role};
}

export async function incidentAccess(req:Request,db:Prisma.TransactionClient=prisma,allowReset=false) {
  const session=getSessionFromRequest(req);
  if (!session) return null;
  const username=session.sub;
  if (!session.member) return username===getAdminCredentials().username ? {username,role:"admin",businessIds:undefined,memberId:undefined} : null;
  const member=await db.incidentMember.findUnique({
    where:{id:session.member.memberId,username,enabled:true,revision:session.member.revision},
    select:{id:true,role:true,businessIds:true,accountType:true,allBusinesses:true,mustChangePassword:true},
  });
  const role=member && accountRole(member);
  if(!member || !role || (role==="reset"&&!allowReset) || username===getAdminCredentials().username)return null;
  const rows=await db.businessSystem.findMany({where:role==="viewer"&&member.allBusinesses?{}:{id:{in:member.businessIds}},select:{id:true}});
  return {username,role,memberId:member.id,businessIds:rows.map(b=>b.id)};
}

export type IncidentUser=NonNullable<Awaited<ReturnType<typeof incidentAccess>>>;
export function incidentScope(user:IncidentUser):Prisma.IncidentWhereInput {
  if(user.role==="admin")return {};
  return {businessId:{in:user.businessIds??[]},...(user.role==="viewer"?{}:
    {assigneeMemberId:user.memberId,assignee:user.username})};
}

export async function denied(user:IncidentUser,action:string) {
  await writeAuditLog({actor:user.username,action:"access.denied",targetType:"incident",targetId:action});
  return jsonError("当前账号无此操作权限",403);
}

export function incidentBody(req:Request) {
  if (req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0].trim()!=="application/json")
    return {ok:false as const,response:jsonError("仅允许站内 JSON 请求",403)};
  return parseJsonBody(req);
}
