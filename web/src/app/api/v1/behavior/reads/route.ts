import {businessVisit} from "@/lib/health-checks";
import { requireReadSession,jsonError } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import { DAY } from "@/lib/behavior-rules";
import { parsePaginationParams } from "@/lib/pagination";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params=new URL(req.url).searchParams;
  const days=Number(params.get("days")||1);
  if (![1,7,30].includes(days)) return jsonError("时间范围无效",400);
  const {take,skip}=parsePaginationParams(params,{defaultPageSize:10,maxPageSize:20});
  const now=Date.now();
  const rows=await prisma.$queryRaw`
    SELECT v."occurredAt",a.host,e.method,e."normalizedPath",e."resourceKind",n.name,
      x->>'code' AS code,x->>'reason' AS reason,count(*) OVER()::int AS total
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    LEFT JOIN "AgentNode" n ON n.id=v."agentId" CROSS JOIN LATERAL jsonb_array_elements(v.alerts) x
    WHERE ${businessVisit} AND v."occurredAt">${new Date(now-days*DAY)} AND v."occurredAt"<=${new Date(now)}
      AND v.alerts<>'[]'::jsonb AND NOT a."inventoryExcluded" AND a.exposure<>'internal'
      AND x->>'code' IN ('BEHAVIOR_DISTINCT','BEHAVIOR_PAGED','BEHAVIOR_DOWNLOAD')
    ORDER BY v."occurredAt" DESC,v.id,code LIMIT ${take} OFFSET ${skip}`;
  return Response.json({rows},{headers:{"Cache-Control":"private, no-store"}});
}
