import { Prisma } from "@prisma/client";
import { apiMatch,apiScope,type MarkSpec } from "./traffic-marks";
import { day,step } from "./baseline-rules";

type DB=Prisma.TransactionClient;
// Enqueue within the correction transaction. Coalesce overlapping edits and only
// replay retained windows that have already been analysed.
export async function queueVisits(db:DB,agent:string,where:Prisma.Sql,from=new Date(Date.now()-day)){
  return db.$executeRaw`INSERT INTO "BaselineRecheck" ("agentId",at,scope)
    SELECT DISTINCT v."agentId",date_bin('5 minutes',v."occurredAt",timestamp '2000-01-01'),'api'
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    WHERE v."agentId"=${agent} AND v."occurredAt">=${from} AND (${where})
      AND v."occurredAt"<(SELECT max(at)+interval '5 minutes' FROM "BaselineSample")
    ON CONFLICT DO NOTHING`;
}
export async function queueMark(db:DB,agent:string,spec:MarkSpec,startsAt:Date){
  if(apiScope(spec.scope))return queueVisits(db,agent,apiMatch(spec),new Date(Math.max(+startsAt,Date.now()-day)));
  if(spec.trust!=="watch"&&spec.zone!=="internal"&&!spec.businessId)return;
  await db.$executeRaw`INSERT INTO "BaselineRecheck" ("agentId",at,scope)
    SELECT DISTINCT ${agent},s.at,'network' FROM "BaselineSample" s JOIN "BaselineObject" o ON s."objectId"=o.id
    WHERE o."agentId"=${agent} AND o.kind='network' AND s.at>=${new Date(Math.max(+startsAt-step,Date.now()-7*day))}
    ON CONFLICT DO NOTHING`;
}
export async function queueReview(db:DB,r:{agentId:string;kind:string;firstAt:Date;lastAt:Date}){
  const scope=r.kind==="egress"?"network":"api";
  await db.$executeRaw`INSERT INTO "BaselineRecheck" ("agentId",at,scope)
    SELECT DISTINCT ${r.agentId},s.at,${scope} FROM "BaselineSample" s JOIN "BaselineObject" o ON o.id=s."objectId"
    WHERE o."agentId"=${r.agentId} AND o.kind=${scope} AND s.at BETWEEN ${new Date(Math.floor(+r.firstAt/step)*step)} AND ${r.lastAt}
    ON CONFLICT DO NOTHING`;
}
