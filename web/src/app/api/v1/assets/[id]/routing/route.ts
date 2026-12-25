import { randomUUID } from "node:crypto";
import { z } from "zod";
import { jsonError,parseJsonBody,requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { mappingSchema,routeMap } from "@/lib/api-routing";
import prisma from "@/lib/prisma";

type Context={params:Promise<{id:string}>};
export async function GET(req:Request,{params}:Context) {
  const auth=await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const {id}=await params;
  if (!await prisma.asset.findFirst({where:{id,inventoryExcluded:false},select:{id:true}})) return jsonError("资产不存在",404);
  const [mapping,agents]=await Promise.all([routeMap(prisma,id),prisma.agentNode.findMany({
    where:{status:"active"},select:{id:true,name:true},orderBy:{name:"asc"},
  })]);
  return Response.json({mapping,agents},{headers:{"Cache-Control":"no-store"}});
}

export async function PUT(req:Request,{params}:Context) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const {id}=await params;
  const body=await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed=z.object({revision:z.string().uuid().nullable(),mapping:mappingSchema.nullable()}).strict().safeParse(body.data);
  if (!parsed.success) return jsonError("请检查入口协议、端口或重复节点",400);
  const {mapping,revision}=parsed.data;
  return prisma.$transaction(async tx=>{
    const assets=await tx.$queryRaw<{id:string}[]>`SELECT id FROM "Asset" WHERE id=${id} AND NOT "inventoryExcluded" FOR UPDATE`;
    if (!assets.length) return jsonError("资产不存在",404);
    const previous=await routeMap(tx,id);
    if ((previous?.revision ?? null)!==revision) return jsonError("映射已变化，请刷新后重试",409);
    const version=randomUUID();
    if (mapping) {
      const ids=[...new Set(mapping.nodes.map(n=>n.agentId))];
      if (await tx.agentNode.count({where:{id:{in:ids},status:"active"}})!==ids.length) return jsonError("节点不存在或已停用",400);
      await tx.$executeRaw`INSERT INTO "ApiRouteMap" ("assetId",entries,nodes,"includeUnknown",revision)
        VALUES (${id},${mapping.entries}::text[],${JSON.stringify(mapping.nodes)}::jsonb,${mapping.includeUnknown},${version})
        ON CONFLICT ("assetId") DO UPDATE SET entries=excluded.entries,nodes=excluded.nodes,
          "includeUnknown"=excluded."includeUnknown",revision=excluded.revision`;
    } else {
      await tx.$executeRaw`DELETE FROM "ApiRouteMap" WHERE "assetId"=${id}`;
    }
    const next=mapping ? {...mapping,revision:version} : null;
    await tx.auditLog.create({data:{actor:auth.username,action:"asset.api-routing",targetType:"asset",targetId:id,
      detailJson:{previous,next}}});
    return Response.json({mapping:next});
  });
}
