import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAdminSession, requireReadSession, jsonError, parseJsonBody } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import { hostBatch } from "@/lib/host-inventory";
import { inventoryWithDiagnostics, registerHosts } from "@/lib/inventory-store";

export async function GET(req:Request) {
  const auth=await requireReadSession(req);
  if(!auth.ok) return auth.response;
  const items=await inventoryWithDiagnostics();
  return NextResponse.json({items},{headers:{"Cache-Control":"no-store"}});
}

const action=z.discriminatedUnion("action",[
  z.object({action:z.literal("register"),entries:hostBatch}).strict(),
  z.object({action:z.literal("remove"),id:z.string().min(1).max(64)}).strict(),
]);
export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok) return auth.response;
  if(req.headers.get("content-type")?.split(";")[0]!=="application/json" || req.headers.get("sec-fetch-site")==="cross-site")
    return jsonError("请从管理控制台操作。",403);
  if(Number(req.headers.get("content-length"))>512*1024) return jsonError("导入内容过大。",413);
  const body=await parseJsonBody(req);
  if(!body.ok) return body.response;
  const input=action.safeParse(body.data);
  if(!input.success) return jsonError("请检查主机名称、IPv4 地址和 SSH 端口，每次最多登记 1000 台。");
  const data=input.data;
  if(data.action==="register") return NextResponse.json(await registerHosts(data.entries,auth.username));
  const removed=await prisma.$transaction(async tx=>{
    const {count}=await tx.pendingHost.deleteMany({where:{id:data.id}});
    if(count) await tx.auditLog.create({data:{actor:auth.username,action:"device.unregister",targetType:"pendingHost",targetId:data.id}});
    return count;
  });
  return removed?NextResponse.json({ok:true}):jsonError("该登记已移除或已完成接入。",404);
}
