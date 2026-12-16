import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { getSessionFromRequest, jsonError, parseJsonBody } from "./api-auth";
import { getAdminCredentials } from "./auth";
import { roles } from "./incident-workflow";
import prisma from "./prisma";

const derive=promisify<string,string,number,Buffer>(scrypt);
export async function hashPassword(password:string,salt=randomBytes(16).toString("hex")) {
  const key=await derive(password,salt,64);
  return salt+":"+key.toString("hex");
}

export async function memberLogin(username:string,password:string) {
  if (username===getAdminCredentials().username) return null;
  const member=await prisma.incidentMember.findUnique({where:{username}});
  const hash=await hashPassword(password,member?.passwordHash.split(":")[0]);
  if (!member?.enabled || !Object.hasOwn(roles,member.role) || !/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(member.passwordHash) ||
      !timingSafeEqual(Buffer.from(hash),Buffer.from(member.passwordHash))) return null;
  return {memberId:member.id,revision:member.revision,role:member.role};
}

export async function incidentAccess(req:Request) {
  const session=getSessionFromRequest(req);
  if (!session) return null;
  const username=session.sub;
  if (!session.member) return username===getAdminCredentials().username ? {username,role:"admin",businessIds:undefined} : null;
  const member=await prisma.incidentMember.findUnique({
    where:{id:session.member.memberId,username,enabled:true,revision:session.member.revision},
    select:{role:true,businessIds:true},
  });
  return member && Object.hasOwn(roles,member.role) && username!==getAdminCredentials().username ? {username,...member} : null;
}

export function incidentBody(req:Request) {
  if (req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0].trim()!=="application/json")
    return {ok:false as const,response:jsonError("仅允许站内 JSON 请求",403)};
  return parseJsonBody(req);
}
