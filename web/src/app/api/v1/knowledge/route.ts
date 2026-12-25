import { Prisma } from "@prisma/client";
import { requireAdminSession, requireReadSession,jsonError,parseJsonBody } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import { buildPaginationMeta,parsePaginationParams } from "@/lib/pagination";
import { entryTopic } from "@/lib/passive-topics";
import { CatalogError,changeKnowledge,correlate,editionFields,entriesOf,latest,operation } from "@/lib/knowledge";

const respond=(body:unknown)=>Response.json(body,{headers:{"Cache-Control":"private, no-store"}});

export async function GET(req:Request) {
  const auth=await requireReadSession(req);
  if(!auth.ok) return auth.response;
  const params=new URL(req.url).searchParams;
  const {page,pageSize}=parsePaginationParams(params,{maxPageSize:50});
  const sources=await prisma.knowledgeEdition.findMany({distinct:["source"],orderBy:{id:"desc"},select:{source:true}});
  const source=params.get("source")||sources[0]?.source;
  const edition=source?await latest(prisma,source):null;
  const history=edition?await prisma.knowledgeEdition.findMany({where:{source},orderBy:{id:"desc"},select:editionFields}):[];
  const query=params.get("q")?.trim().toLowerCase().slice(0,180);
  const level=params.get("severity");
  const topic=params.get("topic");
  const items=edition?entriesOf(edition.entries):[];
  const filtered=items.filter(r=>(!topic||entryTopic(r)===topic)&&(!level||level===r.severity)&&(!query||
    [r.id,r.name,r.product,...r.cve].join(" ").toLowerCase().includes(query)));
  const results=edition?await correlate(prisma,edition.source,filtered):[];
  const related=results.filter(r=>r.hints.length);
  const rows=params.get("related")==="1"?related:results;
  const pagination=buildPaginationMeta(rows.length,page,pageSize);
  const offset=(pagination.page-1)*pagination.pageSize;
  return respond({sources:sources.map(s=>s.source),history,related:related.length,
    rows:rows.slice(offset,offset+pagination.pageSize),pagination});
}

export async function POST(req:Request) {
  const auth=requireAdminSession(req);
  if(!auth.ok) return auth.response;
  if(!req.headers.get("content-type")?.startsWith("application/json")) return jsonError("请提交 JSON 文件",415);
  const max=2*1024*1024;
  if(Number(req.headers.get("content-length"))>max) return jsonError("文件超过 2 MB",413);
  const body=await parseJsonBody(req);
  if(!body.ok) return body.response;
  if(Buffer.byteLength(JSON.stringify(body.data))>max) return jsonError("文件超过 2 MB",413);
  const parsed=operation.safeParse(body.data);
  if(!parsed.success) return jsonError("请检查操作与版本参数");
  try {
    return respond(await prisma.$transaction(tx=>changeKnowledge(tx,auth.username,parsed.data),
      {isolationLevel:Prisma.TransactionIsolationLevel.Serializable,timeout:15000}));
  } catch(e) {
    if(e instanceof CatalogError) return jsonError(e.message,e.status);
    if(e instanceof Prisma.PrismaClientKnownRequestError && ["P2002","P2034"].includes(e.code)) return jsonError("版本或关联已变化，请刷新后重试",409);
    return jsonError("知识库操作失败，请检查数据库或稍后重试",500);
  }
}
