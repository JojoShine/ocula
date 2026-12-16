import { Prisma, type RuleSource } from "@prisma/client";
import prisma from "./prisma";
import { FIELD_THRESHOLD } from "./field-threshold";
import { downloadPack, parsePack, planChanges, ruleSchema, SourceError, sourceUrl, type SourceRule } from "./rule-source-pack";

type Tx = Prisma.TransactionClient;
export const retired = "external_retired";
const stale = "规则源已变更，请刷新后重试";
const prefix = (sourceId: string) => "EXT_" + sourceId.toUpperCase() + "_";

function audit(tx: Tx, actor: string, action: string, source: RuleSource, details: Prisma.InputJsonObject = {}) {
  return tx.auditLog.create({data: {
    actor, action: "rule_source." + action, targetType: "rule_source", targetId: source.id,
    detailJson: {name: source.name, version: source.version, ...details},
  }});
}

// RiskRule deletion cascades to facts. Lock parents before checking references, retain used definitions.
async function retire(tx: Tx, sourceId: string, keys?: string[]) {
  if (keys && !keys.length) return;
  const code = keys ? {in: keys.map(key => prefix(sourceId) + key)} : undefined;
  await tx.$queryRaw`SELECT id FROM "RiskRule" WHERE "sourceId"=${sourceId} FOR UPDATE`;
  await tx.riskRule.deleteMany({where:{sourceId, code, riskFacts:{none:{}}}});
  const retained = await tx.riskRule.count({where:{sourceId,code}});
  if (retained) await tx.riskRule.updateMany({
    where: {sourceId,code}, data: {enabled:false, category:retired, ...(!keys && {sourceId:null})},
  });
}

async function applyPack(tx: Tx, actor: string, source: RuleSource, rules: SourceRule[]) {
  const base = prefix(source.id);
  const rows = await tx.riskRule.findMany({where:{sourceId:source.id}});
  const previous = rows.filter(row=>row.category !== retired).map(row=>ruleSchema.parse({
    code:row.code.slice(base.length), name:row.name, description:row.description, severity:row.severity,
    remediation:row.remediation, match:row.ruleConfigJson,
  }));
  const {added,updated,removed} = planChanges(previous,rules);
  const values = (r:SourceRule) => ({
    name:r.name, description:r.description, severity:r.severity, remediation:r.remediation, ruleConfigJson:r.match,
    category:FIELD_THRESHOLD, ruleVersion:String(source.version), mode:"observe",
  });
  const archived = new Set(rows.filter(row=>row.category === retired).map(row=>row.code));
  const fresh = added.filter(r=>!archived.has(base+r.code));
  if (fresh.length) await tx.riskRule.createMany({ data:fresh.map(r=>({
    ...values(r), code:base+r.code, sourceId:source.id, isBuiltin:false, enabled:true,
  })) });
  // Never let an upstream change promote a local rule to enforce or undo a local disable.
  for (const r of [...updated, ...added.filter(r=>archived.has(base+r.code))]) {
    await tx.riskRule.update({where:{code:base+r.code}, data:{...values(r),localOverrideJson:Prisma.DbNull}});
  }
  await retire(tx,source.id,removed);
  const delta = {added:added.length,updated:updated.length,removed:removed.length};
  await audit(tx,actor,source.revision === 0 ? "install" : "sync",source,delta);
  return delta;
}

export async function installSource(actor:string,name:string,input:{url:string}|{text:string}) {
  const url = "url" in input ? sourceUrl(input.url) : null;
  const file = "text" in input ? {text:input.text,etag:null} : await downloadPack(url!);
  if (!file) throw new SourceError("规则源没有提供内容");
  const {version,digest,bytes,rules} = parsePack(file.text);
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM "RuleRevision" WHERE id=1 FOR UPDATE`;
    if (await tx.ruleSource.count() >= 20) throw new SourceError("最多保留 20 个规则源，请先卸载不再使用的来源");
    const source = await tx.ruleSource.create({data:{name,url,version,digest,bytes,etag:file.etag}});
    const delta = await applyPack(tx,actor,source,rules);
    return {id:source.id,delta};
  });
}

export async function syncSource(actor:string,source:RuleSource,text?:string) {
  const where = {id:source.id,revision:source.revision};
  if (source.url ? text !== undefined : text === undefined) throw new SourceError("更新方式与规则源类型不符");
  try {
    const file = source.url ? await downloadPack(source.url,source.etag) : {text:text!,etag:null};
    const pack = file ? parsePack(file.text) : null;
    if (pack && pack.version < source.version) throw new SourceError("版本低于当前版本，已拒绝回退");
    if (pack && pack.version === source.version && pack.digest !== source.digest) {
      throw new SourceError("同版本内容不一致，请先递增规则包版本");
    }
    const now = new Date();
    const changed = pack && pack.digest !== source.digest ? pack : null;
    return await prisma.$transaction(async tx=>{
      const saved = await tx.ruleSource.update({where, data:{
        checkedAt:now,lastError:null,revision:{increment:1},etag:file?.etag === undefined ? source.etag : file.etag,
        ...(changed && {version:changed.version,digest:changed.digest,bytes:changed.bytes,syncedAt:now}),
      }});
      if (changed) return {delta:await applyPack(tx,actor,saved,changed.rules)};
      return {delta:null};
    }, {timeout:15000});
  } catch (e) {
    const message = e instanceof SourceError ? e.message : "更新失败，请刷新后重试";
    await prisma.ruleSource.updateMany({where,data:{checkedAt:new Date(),lastError:message,revision:{increment:1}}});
    throw new SourceError(message);
  }
}

export async function manageSource(actor:string,id:string,revision:number,action:"enable"|"pause"|"uninstall") {
  return prisma.$transaction(async tx=>{
    const source = await tx.ruleSource.update({
      where:{id,revision},data:{revision:{increment:1},...(action !== "uninstall" && {enabled:action === "enable"})},
    });
    if (action === "uninstall") {
      await retire(tx,id);
      await tx.ruleSource.delete({where:{id}});
    }
    await audit(tx,actor,action,source);
  });
}

export async function getSource(id:string,revision:number) {
  const source = await prisma.ruleSource.findUnique({where:{id,revision}});
  if (!source) throw new SourceError(stale);
  return source;
}

export async function syncDueSources() {
  const due = await prisma.ruleSource.findMany({where:{
    enabled:true,url:{not:null},checkedAt:{lt:new Date(Date.now()-86400000)},
  },orderBy:{checkedAt:"asc"},take:3});
  for (const source of due) {
    try { await syncSource("Ocula",source); }
    catch { console.warn("[ocula] rule source sync failed",source.id); }
  }
}

const state = globalThis as typeof globalThis & { ruleSourceTimer?: NodeJS.Timeout };
export function startSourceSync() {
  if (state.ruleSourceTimer) return;
  const run = () => syncDueSources().catch(()=>console.warn("[ocula] rule source scheduler unavailable"));
  state.ruleSourceTimer = setInterval(run, 5*60_000);
  state.ruleSourceTimer.unref();
  void run();
}
