import { createHash } from "node:crypto";
import { z } from "zod";
import { Prisma } from "@prisma/client";
import {ruleTopic} from "./passive-topics";
import {indexChecks, passiveSignals} from "./passive-analysis";
import { ELIGIBLE_FACT_WHERE } from "./fact-eligibility";

export class CatalogError extends Error {
  constructor(message:string, readonly status=400) { super(message); }
}
const text=(size:number)=>z.string().trim().min(1).max(size).regex(/^[^\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]+$/);
const key=text(128).regex(/^[A-Za-z0-9_.:() -]+$/);
const sourceName=text(64).regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/);
const severity=z.enum(["info","low","medium","high","critical"]);
const entry=z.object({
  id:key,name:text(180),severity,
  cve:z.array(z.string().regex(/^CVE-\d{4}-\d{4,12}$/)).max(16).default([]).transform(v=>[...new Set(v)].sort()),
  sourceCount:z.number().int().positive().max(100000).default(1),
  affected:text(500).optional(),remediation:text(500).optional(),
  product:text(80).optional(),
  passive:z.object({
    ruleCode:text(64).refine(code=>!!ruleTopic(code)),
    minEvidence:z.number().int().min(1).max(20),
    versions:z.array(z.string().regex(/^\d{1,6}(?:\.\d{1,6}){1,3}(?:[-+][a-z0-9.-]{1,16})?$/i)).min(1).max(30).optional(),
  }).strict().optional(),
}).strict().refine(r=>!r.passive?.versions || !!r.product);
const catalog=z.object({
  format:z.enum(["afrog.metadata.catalog.v1","ocula.knowledge.v1"]),
  source:sourceName,sourceVersion:text(64).regex(/^[a-zA-Z0-9._+-]+$/),
  note:text(500).optional(),entryCount:z.number().int().optional(),templateCount:z.number().int().optional(),
  entries:z.array(entry).max(5000),
  remove:z.array(key).max(5000).default([]),
}).strict();
export type KnowledgeEntry=z.infer<typeof entry>;
type Db=Prisma.TransactionClient;
export const editionFields={id:true,source:true,version:true,createdAt:true,total:true,added:true,updated:true,removed:true,restoredFrom:true} as const;
export const latest=(db:Db,source:string)=>db.knowledgeEdition.findFirst({where:{source},orderBy:{id:"desc"}});
export const entriesOf=(raw:unknown)=>z.array(entry).parse(raw);
const digest=(rows:KnowledgeEntry[])=>createHash("sha256").update(JSON.stringify(rows)).digest("hex");

export function parseCatalog(input:unknown) {
  const parsed=catalog.safeParse(input);
  if (!parsed.success) throw new CatalogError("目录格式错误，请检查 "+(parsed.error.issues[0].path.join(".")||"根节点")+"。仅接受知识元数据。");
  const pack=parsed.data;
  const seen=new Map<string,KnowledgeEntry>();
  for (const item of pack.entries) {
    const old=seen.get(item.id);
    if (old && JSON.stringify(old)!==JSON.stringify(item)) throw new CatalogError("同一编号存在不同内容，请先核对重复条目");
    seen.set(item.id,item);
  }
  if (pack.remove.some(id=>seen.has(id))) throw new CatalogError("同一编号不能同时更新和移除");
  if (pack.entryCount!==undefined && pack.entryCount!==pack.entries.length) throw new CatalogError("目录条数与声明不一致");
  if (pack.templateCount!==undefined && pack.templateCount!==pack.entries.reduce((n,r)=>n+r.sourceCount,0)) throw new CatalogError("来源条数与声明不一致");
  return {...pack,entries:[...seen.values()],duplicates:pack.entries.length-seen.size};
}

// Absence from an update never deletes an entry. Only explicit removals or rollback can do so.
export function mergeCatalog(before:KnowledgeEntry[], incoming:KnowledgeEntry[], remove:string[],restore=false) {
  const old=new Map(before.map(e=>[e.id,e]));
  const next=restore ? new Map<string,KnowledgeEntry>() : new Map(old);
  for(const id of remove) next.delete(id);
  let added=0,updated=0;
  for(const item of incoming) {
    const prior=old.get(item.id);
    if(!prior) added++;
    else if(JSON.stringify(prior)!==JSON.stringify(item)) updated++;
    next.set(item.id,item);
  }
  if(next.size>5000 || !next.size) throw new CatalogError("每个来源需保留 1 至 5000 条知识");
  const rows=[...next.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  return {rows,digest:digest(rows),added,updated,removed:before.length+added-next.size,total:next.size};
}
const revision=z.number().int().min(0).max(2147483647);
export const operation=z.discriminatedUnion("action",[
  z.object({action:z.literal("preview"),pack:z.unknown()}).strict(),
  z.object({action:z.literal("import"),pack:z.unknown(),parent:revision}).strict(),
  z.object({action:z.literal("restore"),id:revision,parent:revision}).strict(),
  z.object({action:z.literal("link"),factId:text(128),cycle:revision,editionId:revision,entryId:key}).strict(),
  z.object({action:z.literal("unlink"),factId:text(128),cycle:revision,editionId:revision,entryId:key}).strict(),
]);
export async function changeKnowledge(db:Db,user:string,cmd:z.infer<typeof operation>) {
  if (cmd.action==="link" || cmd.action==="unlink") {
    const {factId,cycle,editionId,entryId}=cmd;
    const fact=await db.riskFact.findFirst({where:{...ELIGIBLE_FACT_WHERE,id:factId,reopenCount:cycle},select:{status:true}});
    if(!fact || fact.status==="fixed") throw new CatalogError("风险不可编辑，请刷新",409);
    if(cmd.action==="link") {
      const edition=await db.knowledgeEdition.findUnique({where:{id:editionId}});
      if(!edition || await db.knowledgeEdition.findFirst({where:{source:edition.source,id:{gt:edition.id}},select:{id:true}})) throw new CatalogError("知识库版本已变化，请刷新",409);
      const item=entriesOf(edition.entries).find(e=>e.id===entryId);
      if(!item) throw new CatalogError("条目不存在",404);
      await db.knowledgeLink.create({data:{factId,cycle,editionId,entryId,entry:item}});
    } else {
      const removed=await db.knowledgeLink.deleteMany({where:{factId,cycle,editionId,entryId}});
      if(!removed.count) throw new CatalogError("关联已变化，请刷新",409);
    }
    await db.auditLog.create({data:{actor:user,action:"knowledge."+cmd.action,targetType:"risk_fact",targetId:factId,detailJson:{cycle,editionId,entryId}}});
    return {ok:true,binding:await factKnowledge(db,factId,cycle)};
  }
  const prior=cmd.action==="restore"?await db.knowledgeEdition.findUnique({where:{id:cmd.id}}):null;
  if(cmd.action==="restore" && !prior) throw new CatalogError("未找到历史版本",404);
  const pack=prior ? {source:prior.source,sourceVersion:prior.version,entries:entriesOf(prior.entries),remove:[],duplicates:0}
    :parseCatalog("pack" in cmd?cmd.pack:null);
  const source=pack.source,version=pack.sourceVersion;
  const current=await latest(db,source);
  const parent=current?.id??0;
  if(cmd.action!=="preview" && parent!==cmd.parent) throw new CatalogError("当前版本已变化，请重新预览",409);
  const {rows,digest:hash,...delta}=mergeCatalog(current?entriesOf(current.entries):[],pack.entries,pack.remove,!!prior);
  const preview={...delta,source,version,parent,duplicates:pack.duplicates,unchanged:current?.digest===hash};
  if(preview.unchanged) return preview;
  if(!prior && await db.knowledgeEdition.findFirst({where:{source,version},select:{id:true}})) throw new CatalogError("版本已使用，请更新 sourceVersion 或从历史版本回滚",409);
  if(cmd.action==="preview") return preview;
  const saved=await db.knowledgeEdition.create({data:{source,version,parent,restoredFrom:prior?.id,digest:hash,entries:rows,...delta},select:{id:true}});
  await db.auditLog.create({data:{actor:user,action:"knowledge."+cmd.action,targetType:"knowledge",targetId:String(saved.id),detailJson:{...preview,digest:hash,restoredFrom:prior?.id??null}}});
  return {...preview,id:saved.id};
}

export async function factKnowledge(db:Db,factId:string,cycle:number) {
  const link=await db.knowledgeLink.findUnique({where:{factId_cycle:{factId,cycle}},include:{edition:{select:{source:true,version:true}}}});
  return link?{...link.edition,editionId:link.editionId,entry:entry.parse(link.entry)}:null;
}
export type KnowledgeBinding=NonNullable<Awaited<ReturnType<typeof factKnowledge>>>;

export type KnowledgeHint={host:string;requests?:number;reason:string;factId?:string;status?:string;assignee?:string|null;version?:string};
export type KnowledgeRow=KnowledgeEntry & {hints:KnowledgeHint[]};

// Only correlate inventory declarations and findings already recorded by Ocula.
export async function correlate(db:Db,source:string,rows:KnowledgeEntry[]):Promise<KnowledgeRow[]> {
  const cves=[...new Set(rows.flatMap(r=>r.cve))];
  const products=[...new Set(rows.flatMap(r=>r.product && !r.passive?[r.product]:[]))];
  const [assets,facts,signals]=await Promise.all([
    db.asset.findMany({where:{inventoryExcluded:false, status:{not:"ignored"},
      OR:[{tags:{hasSome:cves}},{serviceName:{in:products}}]},select:{id:true,host:true,tags:true,serviceName:true}}),
    db.riskFact.findMany({where:{...ELIGIBLE_FACT_WHERE,
      OR:[{knowledgeLinks:{some:{edition:{source}}}},
        {source:{in:["passive_traffic","both"]},rule:{cveId:{in:cves}}}]},
      orderBy:{lastSeenAt:"desc"},
      select:{id:true,assignee:true,status:true,reopenCount:true,source:true,rule:{select:{cveId:true}},asset:{select:{host:true}},
        knowledgeLinks:{where:{edition:{source}},select:{cycle:true,entryId:true,edition:{select:{version:true}}}}}}),
    rows.some(r=>r.passive)?passiveSignals(db):[],
  ]);
  const hints=new Map<string,KnowledgeHint[]>();
  function add(key:string,hint:KnowledgeHint) {
    const list=hints.get(key)??[];
    list.push(hint);hints.set(key,list);
  }
  const traffic=assets.length?await db.$queryRaw<{id:string;requests:bigint}[]>`
    SELECT e."assetId" AS id, count(*) AS requests FROM "ApiEndpoint" e
    JOIN "ApiVisit" v ON v."endpointId"=e.id
    WHERE e."assetId" IN (${Prisma.join(assets.map(a=>a.id))}) AND e."resourceKind"='api'
      AND v."occurredAt" > CURRENT_TIMESTAMP - INTERVAL '24 hours' AND v."occurredAt" <= CURRENT_TIMESTAMP
    GROUP BY e."assetId"`:[];
  const byAsset=new Map(traffic.map(t=>[t.id,Number(t.requests)]));
  for(const a of assets) {
    const requests=byAsset.get(a.id)??0;
    for(const tag of a.tags) if(tag.startsWith("CVE-")) add(tag,{host:a.host,requests,reason:"资产标签 "+tag});
    if(a.serviceName) add("product:"+a.serviceName,{host:a.host,requests,reason:"资产服务名一致，版本待核实"});
  }
  for(const f of facts) {
    const link=f.knowledgeLinks.find(l=>l.cycle===f.reopenCount);
    const info={host:f.asset.host,factId:f.id,status:f.status,assignee:f.assignee};
    if(link) add("id:"+link.entryId,{...info,reason:"人工关联",version:link.edition.version});
    else if(f.rule.cveId && f.source!=="active_probe") add(f.rule.cveId,{...info,reason:"已有流量风险的 CVE 一致"});
  }
  const checks=indexChecks(rows);
  for(const signal of signals) for(const item of checks(signal)) {
    add("id:"+item.id,{host:signal.host,factId:signal.id,status:signal.status,assignee:signal.assignee,
      reason:"被动条件匹配 · "+signal.name+" · 近 24 小时 "+signal.count+" 次证据"});
  }
  return rows.map(r=>({...r,hints:["id:"+r.id,...r.cve,...(r.product && !r.passive?["product:"+r.product]:[])].flatMap(k=>hints.get(k)??[])}));
}
