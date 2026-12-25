import { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { optionalPagination } from "@/lib/pagination";
import prisma from "@/lib/prisma";
import { SourceError, maxBytes } from "@/lib/rule-source-pack";
import { getSource, installSource, manageSource, retired, syncSource } from "@/lib/rule-sources";

const name = z.string().trim().min(1).max(60);
const text = z.string().min(1).max(maxBytes);
const target = {id:z.string().min(1).max(64), revision:z.number().int().nonnegative()};
const command = z.union([
  z.object({action:z.literal("subscribe"),name,url:z.string().trim().min(1).max(1024)}).strict(),
  z.object({action:z.literal("import"),name,text}).strict(),
  z.object({...target,action:z.literal("sync"),text:text.optional()}).strict(),
  z.object({...target,action:z.enum(["enable","pause","uninstall"])}).strict(),
]);

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const {range,pagination} = await optionalPagination(new URL(req.url).searchParams,()=>prisma.ruleSource.count());
  const sources = await prisma.ruleSource.findMany({
    ...range, orderBy:{id:"desc"}, select:{
      id:true,name:true,url:true,version:true,bytes:true,enabled:true,checkedAt:true,syncedAt:true,
      revision:true,lastError:true,_count:{select:{rules:{where:{category:{not:retired}}}}},
    },
  });
  return Response.json({sources,pagination});
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (!req.headers.get("content-type")?.startsWith("application/json")) return jsonError("请提交 JSON 请求",415);
  if (Number(req.headers.get("content-length")) > 2*1024*1024) return jsonError("请求过大",413);
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed = command.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查来源名称、地址和规则包大小");
  const data = parsed.data;
  try {
    if (data.action === "subscribe" || data.action === "import") {
      return Response.json(await installSource(auth.username,data.name,data),{status:201});
    }
    if (data.action === "sync") {
      return Response.json(await syncSource(auth.username,await getSource(data.id,data.revision),data.text));
    }
    await manageSource(auth.username,data.id,data.revision,data.action);
    return Response.json({ok:true});
  } catch (error) {
    if (error instanceof SourceError) return jsonError(error.message);
    if (error instanceof Prisma.PrismaClientKnownRequestError) {
      if (error.code === "P2002") return jsonError("该来源名称或地址已存在",409);
      if (error.code === "P2025") return jsonError("规则源已变化，请刷新后重试",409);
    }
    return jsonError("规则源操作失败，请重试",500);
  }
}
