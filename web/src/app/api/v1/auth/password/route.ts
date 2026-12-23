import { z } from "zod";
import { hashPassword, incidentBody, memberLogin } from "@/lib/incident-access";
import { getSessionFromRequest,jsonError } from "@/lib/api-auth";
import { getSessionCookieOptions } from "@/lib/auth";
import { reserveLoginAttempt,clearLoginAttempts } from "@/lib/login-challenge";
import prisma from "@/lib/prisma";
import { NextResponse } from "next/server";

export async function POST(req:Request) {
  const session=getSessionFromRequest(req);
  if(!session?.member)return jsonError("请使用成员账号登录",401);
  const body=await incidentBody(req);
  if(!body.ok)return body.response;
  const parsed=z.object({current:z.string().min(1).max(256),password:z.string().max(256).refine(s=>s.trim().length>=12)})
    .strict().safeParse(body.data);
  if(!parsed.success||parsed.data.current===parsed.data.password)return jsonError("请设置与原密码不同的密码，至少 12 位");
  const actor=session.sub;
  const {memberId,revision}=session.member;
  const key="password:"+actor;
  if(!reserveLoginAttempt(key))return jsonError("尝试过多，请稍后再试",429);
  const member=await memberLogin(actor,parsed.data.current);
  if(!member||member.memberId!==memberId||member.revision!==revision)return jsonError("原密码错误或登录已失效",403);
  const passwordHash=await hashPassword(parsed.data.password);
  const updated=await prisma.$transaction(async tx=>{
    const changed=await tx.incidentMember.updateMany({where:{id:memberId,revision,enabled:true},
      data:{passwordHash,mustChangePassword:false,revision:{increment:1}}});
    if(changed.count) await tx.auditLog.create({data:{actor,action:"member.password",targetType:"incident_member",targetId:actor}});
    return changed.count;
  });
  if(!updated)return jsonError("账号已变更，请重新登录",409);
  clearLoginAttempts(key);
  const response=NextResponse.json({ok:true});
  const {name,...opts}=getSessionCookieOptions(0,req);
  response.cookies.set(name,"",opts);
  return response;
}
