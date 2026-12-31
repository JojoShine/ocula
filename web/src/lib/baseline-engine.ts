import { isDeepStrictEqual } from "node:util";
import { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { collect } from "./baseline-collect";
import { activeMode,biasedTraffic,controlSchema,day,decisions,deviations,periodAt,referencePlan,summarize,trafficReference,trafficSchema,step,valuesSchema,volumeMetric,type Control,type History,type Reference } from "./baseline-rules";

type DB=Prisma.TransactionClient;
export const baselineLock=48151727;
const netKinds=["network","process"];
type Replay={agentId:string;scope:string};
type Target={id:string;agentId:string;kind:string;at:Date;period:string;control:Control};
type Coverage=NonNullable<Reference["coverage"]>;
// Only a stored, nonempty clean subset can contribute volume from a blocked window.
// Manual decisions, pending deviations, gaps and rechecks stay out of this path.
const partial=Prisma.sql`(s.decision='blocked' AND s."incidentId" IS NULL
  AND coalesce((s.reference#>>'{traffic,values,requests}')::int,0)>0
  AND NOT s.blockers && ARRAY['窗口超过处理上限，统计不完整','节点采样中断或缺失','标记为持续关注']::text[])`;
// Check the actual slot before allowing a broader fallback to stand in for it.
// Only the detail view reads observed volumes. They never enter the learned distribution.
export async function trafficCoverage(db:DB,targets:Target[],detail=false){
  const rows=targets.flatMap(({id,agentId,kind,at,period,control},idx)=>{
    if(!["business","api","ip","actor"].includes(kind))return [];
    const cut=Math.min(+at,control.frozen??+at);
    const start=Math.max(cut-30*day,control.since??0,period.startsWith("活动")?control.from??0:0);
    const end=Math.min(Math.floor(cut/step)*step,Math.floor((+at+28800000)/day)*day-28800000);
    return start<end?[{idx,id,agentId,period,start:new Date(start),end:new Date(end)}]:[];
  });
  if(!rows.length)return new Map<number,Coverage>();
  const stats=await db.$queryRaw<(Coverage & {idx:number})[]>`
    SELECT t.idx,count(*)::int total,count(DISTINCT (s.at+interval '8 hours')::date)::int days,
      count(*) FILTER(WHERE s.decision IN ('ready','normal') OR ${partial})::int admitted,
      count(*) FILTER(WHERE s.decision IN ('blocked','pending') AND cardinality(s.blockers)>0 AND NOT ${partial})::int isolated
      ${detail?Prisma.sql`,percentile_cont(.5) WITHIN GROUP(ORDER BY (s.values->>'requests')::float8) requests,
        percentile_cont(.5) WITHIN GROUP(ORDER BY (s.values->>'apis')::float8) apis,
        percentile_cont(.5) WITHIN GROUP(ORDER BY (s.values->>'bytes')::float8) bytes`:Prisma.empty}
    FROM jsonb_to_recordset(${JSON.stringify(rows)}::jsonb)
      AS t(idx int,id text,"agentId" text,period text,start timestamp,"end" timestamp)
    JOIN "BaselineSample" s ON s."objectId"=t.id AND s.period=t.period AND s.at>=t.start AND s.at<t."end"
    WHERE s.decision IN ('ready','normal','pending','blocked') AND s."incidentId" IS NULL
      AND (${partial} OR NOT s.blockers && ARRAY['窗口超过处理上限，统计不完整','节点采样中断或缺失','缺少响应、状态或完整观测','标记为持续关注']::text[])
      AND NOT EXISTS(SELECT FROM "BaselineRecheck" q WHERE q.at=s.at AND q."agentId"=t."agentId" AND q.scope='api')
    GROUP BY t.idx`;
  return new Map(stats.map(({idx,...coverage})=>[idx,coverage]));
}

export async function analyzeBaselineWindow(db:DB,start:number,replay?:Replay){
  const at=new Date(start);
  const kinds=replay?.scope==="network"?netKinds:["api","business","actor","ip"];
  const previous=replay?await db.baselineSample.findMany({where:{at,object:{agentId:replay.agentId,kind:{in:kinds}}},
    include:{object:{select:{kind:true,subject:true,control:true}}}}):[];
  if(replay&&!previous.length)return 0;
  const byObject=new Map(previous.map(s=>[s.objectId,s]));
  const protectedSubjects=new Set(previous.filter(s=>{
    const c=controlSchema.parse(s.object.control);
    return s.incidentId||!["ready","blocked","moved"].includes(s.decision)||s.period.startsWith("活动")
      ||c.frozen||start<(c.since??0);
  })
    .map(s=>s.object.kind+"/"+s.object.subject));
  const groups=(await collect(db,start,replay)).filter(g=>!replay||g.agentId===replay.agentId&&kinds.includes(g.kind)
    &&!protectedSubjects.has(g.kind+"/"+g.subject));
  if(replay&&!groups.length)return 0;
  const audit:Prisma.AuditLogCreateManyInput[]=[];
  if(replay){
    const present=new Set(groups.map(g=>g.id));
    const stale=previous.filter(s=>!present.has(s.objectId)&&s.decision!=="moved"&&!protectedSubjects.has(s.object.kind+"/"+s.object.subject));
    if(stale.length){
      await db.baselineSample.updateMany({where:{at,objectId:{in:stale.map(s=>s.objectId)}},
        data:{decision:"moved",revision:{increment:1}}});
      for(const s of stale)audit.push({actor:"system",targetType:"baseline",targetId:s.objectId,action:"baseline.recheck",
        detailJson:{at:at.toISOString(),previous:s.decision,note:"归类已变化，原窗口保留但不再学习"}});
    }
  }
  const changed=new Set((await db.baselineObject.findMany({where:{revision:{gt:0}},select:{id:true}})).map(o=>o.id));
  for(let from=0;from<groups.length;){
    const size=changed.has(groups[from].id)?1:120;
    const page=groups.slice(from,from+size);
    const custom=page.findIndex((g,i)=>i>0&&changed.has(g.id));
    if(custom>0)page.length=custom;
    from+=page.length;
    const objects=page.map(({id,kind,agentId,subject,cohort,label,businessId,zone})=>({id,kind,agentId,subject,cohort,label,businessId,zone}));
    await db.$executeRaw`INSERT INTO "BaselineObject" (id,kind,"agentId",subject,cohort,label,"businessId",zone,latest)
      SELECT x.*,${at} FROM jsonb_to_recordset(${JSON.stringify(objects)}::jsonb)
        AS x(id text,kind text,"agentId" text,subject text,cohort text,label text,"businessId" text,zone text)
      ON CONFLICT (id) DO UPDATE SET latest=excluded.latest,label=excluded.label,"businessId"=excluded."businessId"
      WHERE "BaselineObject".latest<excluded.latest`;
    const ids=objects.map(o=>o.id);
    const controls=new Map((await db.baselineObject.findMany({where:{id:{in:ids}},select:{id:true,control:true}}))
      .map(o=>[o.id,controlSchema.parse(o.control)]));
    const observing=page.filter(g=>{
      const c=controls.get(g.id)!;
      return !g.traffic&&!c.frozen&&activeMode(c,start)!=="watch"&&g.blocks.size===1&&g.blocks.has("流量用途待核实");
    }).map(g=>g.id);
    const activity=ids.filter(id=>activeMode(controls.get(id)!,start)==="activity");
    // Keep the recheck exclusion local to one object. Expanding the queue across
    // every object on the same agent makes the anti-join grow with the entire inventory.
    const split=page.filter(g=>g.cohort==="user").map(g=>g.id);
    // A separate branch keeps the ordinary time lookup on the covering index.
    // Only unclassified observations need to inspect historical evidence here.
    const range=Prisma.sql`s."objectId"=b.id AND s.at<${at} AND s.at>=${new Date(start-30*day)}
      AND s."incidentId" IS NULL AND ${activity.length
        ?Prisma.sql`(s.period LIKE '活动%')=(b.id=ANY(${activity}::text[]))`
        :Prisma.sql`s.period NOT LIKE '活动%'`}`;
    const dates=await db.$queryRaw<{objectId:string;times:number[]|null;volume:number[]|null}[]>`
      SELECT b.id AS "objectId", h.times,h.volume
      FROM "BaselineObject" b
      CROSS JOIN LATERAL (
        SELECT array_agg((extract(epoch FROM x.at)*1000)::float8 ORDER BY x.at)
          FILTER(WHERE x.strict) AS times,
          array_agg((extract(epoch FROM x.at)*1000)::float8 ORDER BY x.at)
          FILTER(WHERE b.id=ANY(${split}::text[])) AS volume
        FROM (
          SELECT s.at,s.decision<>'blocked' AS strict FROM "BaselineSample" s
          WHERE ${range} AND NOT (b.id=ANY(${observing}::text[]))
            AND (s.decision IN ('ready','normal') OR ${partial})
          UNION ALL
          SELECT s.at,true FROM "BaselineSample" s
          WHERE ${range} AND b.id=ANY(${observing}::text[]) AND s.decision='blocked'
            AND s.blockers=ARRAY['流量用途待核实']::text[] AND s.reference->>'observationOnly'='true'
        ) x
        WHERE NOT EXISTS (
          SELECT FROM "BaselineRecheck" q WHERE q.at=x.at AND q."agentId"=b."agentId"
            AND q.scope=CASE WHEN b.kind IN ('network','process') THEN 'network' WHEN b.kind<>'host' THEN 'api' END)
      ) h
      WHERE b.id=ANY(${ids}::text[]) AND (h.times IS NOT NULL OR h.volume IS NOT NULL)`;
    const times=new Map(dates.map(d=>[d.objectId,d]));
    const plans=new Map(ids.map(id=>{
      const t=times.get(id),c=controls.get(id)!;
      const strict=referencePlan(t?.times??[],start,c,30,observing.includes(id));
      const volume=t?.volume?referencePlan(t.volume,start,c,30):undefined;
      return [id,{strict,volume}];
    }));
    const selected=[...plans].flatMap(([id,{strict,volume}])=>{
      const dates=[...new Set([...strict.times,...(volume?.times??[])])].map(t=>new Date(t));
      return dates.length?[{id,dates}]:[];
    });
    const prior=selected.length?await db.$queryRaw<(History & {objectId:string})[]>`
      SELECT s."objectId",s.at,s.decision,s."values",s.features,s.reference->'traffic' AS traffic
      FROM jsonb_to_recordset(${JSON.stringify(selected)}::jsonb) AS x(id text,dates timestamp[])
      JOIN "BaselineSample" s ON s."objectId"=x.id AND s.at=ANY(x.dates) ORDER BY s.at`:[];
    const byId=new Map<string,History[]>();
    for(const s of prior){
      const rows=byId.get(s.objectId)??[];
      rows.push({...s,values:valuesSchema.parse(s.values),traffic:s.traffic?trafficSchema.parse(s.traffic):undefined});byId.set(s.objectId,rows);
    }
    const coverage=await trafficCoverage(db,page.map(g=>{
      const control=controls.get(g.id)!;
      return {id:g.id,kind:g.kind,agentId:g.agentId,at,period:periodAt(start,control),control};
    }));
    const samples=page.map((g,index)=>{
      const c=controls.get(g.id)!;
      const rows=byId.get(g.id)??[];
      const {strict,volume}=plans.get(g.id)!;
      const subset=new Set(strict.times);
      const history=volume?rows.filter(h=>subset.has(+h.at)):rows;
      const mode=activeMode(c,start);
      const base=summarize(history,strict.info);
      const ref=volume?trafficReference(base,rows,volume):base;
      if(g.traffic&&!c.frozen&&mode!=="watch")ref.traffic=g.traffic;
      const quality=coverage.get(index);
      if(quality&&!ref.observationOnly){
        ref.coverage=quality;
        if(biasedTraffic(quality)){
          for(const key of Object.keys(ref.metrics))if(volumeMetric(key))delete ref.metrics[key];
          ref.state="learning";
          ref.confidence="low";
        }
      }
      if(g.classification.size)ref.classification=[...g.classification];
      if(!ref.windows&&!g.blocks.size)ref.state="learning";
      const reasons=deviations(g.values,ref);
      const features=[...g.features];
      if(g.kind==="process"&&g.zone==="公网"&&ref.basis!=="recent"&&ref.days>=3&&ref.windows>=6&&mode!=="known"){
        // The query already restricts history to the admitted comparison windows.
        const seen=new Set(history.flatMap(h=>h.features));
        const fresh=features.filter(f=>!f.startsWith("域名 ")&&!seen.has(f));
        if(fresh.length)reasons.push("该进程同期新增公网目标 "+fresh.length+" 个");
      }
      if(g.linked)reasons.unshift("同节点此前有敏感读取异常，仅时间关联");
      const blockers=[...g.blocks];
      const decision=reasons.length?"pending":blockers.length?"blocked":c.frozen?"frozen":mode==="watch"?"watch":"ready";
      const priority=g.linked?3:reasons.length>1||reasons.length&&g.zone==="公网"&&g.values.tx>=5242880?2:reasons.length?1:0;
      return {objectId:g.id,at,period:periodAt(start,c),values:g.values,features,reference:ref,reasons,blockers,decision,priority};
    });
    if(!replay){
      await db.baselineSample.createMany({data:samples,skipDuplicates:true});
      continue;
    }
    const updates=samples.filter(s=>{
      const old=byObject.get(s.objectId),c=controls.get(s.objectId)!;
      if(c.frozen||start<(c.since??0)||s.period.startsWith("活动"))return false;
      if(old&&old.decision===s.decision&&JSON.stringify(old.blockers)===JSON.stringify(s.blockers)
        &&JSON.stringify(old.features)===JSON.stringify(s.features)
        &&isDeepStrictEqual((old.reference as Prisma.JsonObject)?.traffic??undefined,s.reference.traffic)){
        const values=valuesSchema.parse(old.values);
        if(Object.keys(values).length===Object.keys(s.values).length&&Object.entries(s.values).every(([k,v])=>values[k]===v))return false;
      }
      audit.push({actor:"system",targetType:"baseline",targetId:s.objectId,action:"baseline.recheck",
        detailJson:{at:at.toISOString(),previous:old?.decision??"new",before:old?.blockers??[],after:s.blockers,
          note:"历史窗口重评 · "+(old?decisions[old.decision]:"新归类")+" → "+decisions[s.decision]}});
      return true;
    });
    if(updates.length)await db.$executeRaw`INSERT INTO "BaselineSample"
        ("objectId",at,period,"values",features,reference,reasons,blockers,decision,priority)
      SELECT * FROM jsonb_to_recordset(${JSON.stringify(updates)}::jsonb) AS x("objectId" text,at timestamp,
        period text,"values" jsonb,features text[],reference jsonb,reasons text[],blockers text[],decision text,priority int)
      ON CONFLICT ("objectId",at) DO UPDATE SET
        "values"=excluded."values",features=excluded.features,reference=excluded.reference,reasons=excluded.reasons,
        blockers=excluded.blockers,decision=excluded.decision,priority=excluded.priority,revision="BaselineSample".revision+1
      WHERE "BaselineSample".decision IN ('ready','blocked','moved') AND "BaselineSample"."incidentId" IS NULL`;
  }
  if(audit.length){
    await db.auditLog.createMany({data:audit});
    await db.$executeRaw`UPDATE "BaselineObject" b SET latest=s.latest FROM (
      SELECT "objectId",max(at) latest FROM "BaselineSample" WHERE "objectId"=ANY(${audit.map(a=>a.targetId)}::text[])
        AND decision<>'moved' GROUP BY "objectId") s WHERE b.id=s."objectId" AND b.latest<>s.latest`;
  }
  return groups.length;
}

export async function runBaselines(now=Date.now()){
  // Allow two minutes for late heartbeats and observation analysis. Catch up in small slices.
  const end=Math.floor((now-120000)/step)*step;
  // Commit each window separately. Re-read the watermark under the same lock
  // as replays and manual reviews, in case another worker advanced it between windows.
  let cursor=end-24*step;
  let populated=0;
  while(populated<3&&cursor<end){
    const result=await prisma.$transaction(async db=>{
      const [lock]=await db.$queryRaw<{ok:boolean}[]>`SELECT pg_try_advisory_xact_lock(${baselineLock}::bigint) AS ok`;
      if(!lock.ok)return null;
      const last=(await db.baselineSample.aggregate({_max:{at:true}}))._max.at;
      const start=Math.max(last?+last+step:end-6*step,cursor);
      if(start>=end)return null;
      const count=await analyzeBaselineWindow(db,start);
      if(cursor===end-24*step){
        await db.baselineSample.deleteMany({where:{incidentId:null,at:{lt:new Date(now-30*day)}}});
        await db.baselineObject.deleteMany({where:{latest:{lt:new Date(now-7*day)},samples:{none:{}},revision:0}});
      }
      return {next:start+step,count};
    },{timeout:45000});
    if(!result)break;
    // Empty windows have no persisted watermark. Skip gaps within the bounded catch-up range.
    cursor=result.next;
    if(result.count)populated++;
  }
}


// Claim and replay atomically. A concurrent correction is queued again after commit.
export async function replayBaselines(limit=3){
  for(let i=0;i<limit;i++){
    const done=await prisma.$transaction(async db=>{
      const [lock]=await db.$queryRaw<{ok:boolean}[]>`SELECT pg_try_advisory_xact_lock(${baselineLock}::bigint) AS ok`;
      if(!lock.ok)return false;
      const next=await db.baselineRecheck.findFirst({orderBy:[{at:"asc"},{agentId:"asc"},{scope:"asc"}]});
      if(!next)return false;
      await db.baselineRecheck.delete({where:{at_agentId_scope:next}});
      await analyzeBaselineWindow(db,+next.at,next);
      return true;
    },{timeout:30000});
    if(!done)break;
  }
}
