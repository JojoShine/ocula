import { randomUUID } from "node:crypto";
import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { assignEndpoint, type BusinessRule } from "@/lib/business";
import { changeField, fieldConcern, FieldConflict, fieldSelection, visibleFields } from "@/lib/field-review";
import prisma from "@/lib/prisma";

const id=z.string().min(1).max(128);
const filters=z.object({assetId:id,state:z.enum(["active","pending","excluded","all"]).default("all"),
  page:z.coerce.number().int().min(1).max(1000000).default(1)});
const size=12;
export async function GET(req:Request) {
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const result=filters.safeParse(Object.fromEntries(new URL(req.url).searchParams));
  if(!result.success)return jsonError("请指定资产和复核状态");
  const {assetId,state,page}=result.data;
  const [counts,rows,systems]=await Promise.all([
    prisma.$queryRaw<{state:string;physical:number;labels:number;apis:number}[]>`
      WITH fields AS (SELECT CASE WHEN s."reviewState" IN ('active','confirmed') THEN 'active' ELSE s."reviewState" END state,
        coalesce(i."logicalId",e.id) AS lid, i."logicalId" AS api,s.direction,s."jsonPath",s."dataType"
        FROM "SensitiveField" s JOIN "ApiEndpoint" e ON e.id=s."endpointId"
        LEFT JOIN "ApiIdentity" i ON i.id=e.id WHERE e."assetId"=${assetId})
      SELECT coalesce(state,'all') state,count(*)::int physical,
        count(DISTINCT (lid,direction,"jsonPath","dataType"))::int labels,count(DISTINCT api)::int apis
      FROM fields GROUP BY GROUPING SETS ((state),())`,
    prisma.sensitiveField.findMany({where:{endpoint:{assetId},...(state==="active"?visibleFields:state==="all"?{}:{reviewState:state})},
      orderBy:[{lastSeenAt:"desc"},{id:"asc"}],take:size,skip:(page-1)*size,
      include:{endpoint:{select:{normalizedPath:true,method:true,resourceKind:true,businessId:true,observedPort:true,asset:{select:{host:true}}}}}}),
    prisma.businessSystem.findMany({select:{id:true,name:true,rules:true}}),
  ]);
  const bySystem=systems.map(s=>({...s,rules:s.rules as BusinessRule[]}));
  const ids=rows.map(f=>f.id);
  const [impacts,history,agents]=await Promise.all([
    prisma.$queryRaw<{id:string;logicalId:string;risks:number}[]>`
      SELECT s.id,coalesce(i."logicalId",s."endpointId") AS "logicalId",count(DISTINCT r.id)::int risks
      FROM "SensitiveField" s LEFT JOIN "ApiIdentity" i ON i.id=s."endpointId"
      LEFT JOIN "RiskFact" r ON r."endpointId"=s."endpointId" AND r."excludedAt" IS NULL AND EXISTS (
        SELECT FROM "FactEvidence" ev WHERE ev."factId"=r.id AND ev."excludedAt" IS NULL
        AND s."dataType"=ANY(ev."matchedDataTypes") AND (cardinality(ev."matchedPaths")=0 OR s."jsonPath"=ANY(ev."matchedPaths")))
      WHERE s.id=ANY(${ids}::text[]) GROUP BY s.id,i."logicalId"`,
    prisma.auditLog.findMany({where:{targetType:"sensitive_field",targetId:{in:ids}},orderBy:{createdAt:"desc"},
      distinct:["targetId"],select:{actor:true,createdAt:true,targetId:true}}),
    prisma.agentNode.findMany({where:{id:{in:rows.flatMap(f=>f.lastAgentId?[f.lastAgentId]:[])}},select:{id:true,name:true}})
  ]);
  return Response.json({counts,page,pageSize:size,items:rows.map(f=>{
    const e=f.endpoint;
    const {id}=assignEndpoint({...e,host:e.asset.host},bySystem);
    const concern=fieldConcern(f,e.resourceKind,e.normalizedPath);
    return {...f,...impacts.find(i=>i.id===f.id),business:systems.find(s=>s.id===id)?.name,
      agent:agents.find(a=>a.id===f.lastAgentId)?.name,concern,history:history.find(h=>h.targetId===f.id)};
  })});
}

const request=z.object({assetId:id,fields:z.array(fieldSelection).min(1).max(50),
  state:z.enum(["confirmed","excluded","active","pending"]),reason:z.string().trim().min(1).max(300)}).strict();

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const result=request.safeParse(body.data);
  if(!result.success)return jsonError("请选择字段并填写复核理由");
  const {assetId,fields,state,reason}=result.data;
  const batch=randomUUID();
  try{
    await prisma.$transaction(async tx=>{
      const rows=await tx.sensitiveField.findMany({where:{endpoint:{assetId},id:{in:fields.map(f=>f.id)}},orderBy:{id:"asc"}});
      if(rows.length!==fields.length)throw new FieldConflict();
      for(const f of rows){
        if(f.reviewRevision!==fields.find(x=>x.id===f.id)?.revision)throw new FieldConflict();
        if(f.reviewState!==state)await changeField(tx,f,{state,reason,actor:auth.username,batch});
      }
    });
    return Response.json({batch});
  }catch(error){
    if(error instanceof FieldConflict)return jsonError("字段范围或版本已变化，请刷新后复核",409);
    throw error;
  }
}
