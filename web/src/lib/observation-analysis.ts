import { egressScope } from "./egress-scope";
import { classifyHealthChecks } from "./health-checks";
import { learningGate } from "./baseline-admission";
import { activeMarks,peerInfo } from "./traffic-marks";
import { outboundBases,volumeDeviation } from "./traffic-insights";
import { createHash } from "node:crypto";
import type { Prisma } from "@prisma/client";
import { assignEndpoint,businessRule } from "./business";
import { internalHost } from "./internal-networks";
import prisma from "./prisma";

const minute=60000, day=1440*minute;
type DB=Prisma.TransactionClient;
type Evidence={reason:string;details:string[];confidence:string;related?:string[]};
type Risk={agentId:string;subject:string;kind:"reading"|"egress";codes:string[];firstAt:Date;lastAt:Date;evidence:Evidence};

function afterHours(date:Date){
  const h=new Date(+date+8*3600000).getUTCHours();
  return h<8 || h>=20;
}
export function periodic(times:number[]){
  if(times.length<5)return false;
  const gaps=times.slice(1).map((t,i)=>t-times[i]);
  const avg=(times[times.length-1]-times[0])/gaps.length;
  return avg>=10000 && gaps.every(g=>Math.abs(g-avg)<=avg*.15);
}

type Read={agentId:string;actor:string;at:Date;endpoint:string;api:string;business:string|null;ip?:string|null;host?:string;
  hashes:string[];sensitive:number;bytes:number;download:boolean;codes:string[]};
type Base={agentId:string;actor:string;median:number;windows:number;days:number};
export function analyzeReads(rows:Read[],base:Base|undefined,now:number){
  const latest=rows[rows.length-1];
  const recent=rows.filter(r=>+r.at>now-30*minute);
  const unique=(rs:Read[])=>new Set(rs.flatMap(r=>r.hashes)).size;
  const count=unique(recent),total=unique(rows);
  const endpoints=new Set(recent.map(r=>r.endpoint)).size;
  const night=unique(recent.filter(r=>afterHours(r.at)));
  const buckets=new Set(rows.filter(r=>r.hashes.length).map(r=>Math.floor(+r.at/(10*minute))));
  const codes:string[]=[];
  const reasons:string[]=[];
  if(endpoints>=3 && count>=30){codes.push("cross");reasons.push("30 分钟跨至少 3 个接口读取至少 30 个不同高敏值");}
  if(buckets.size>=5 && total>=30 && rows.length>=6 && rows.length<=60 && +latest.at- +rows[0].at>=45*minute){
    codes.push("slow");reasons.push("2 小时内分布在 "+buckets.size+" 个十分钟时段，持续至少 45 分钟");
  }
  if(night>=20){codes.push("offhours");reasons.push("北京时间 20:00 至次日 08:00 读取 "+night+" 个不同高敏值");}
  if(base && base.days>=3 && base.windows>=6 && count>=20 && count>=base.median*4){
    codes.push("habit");reasons.push("30 分钟读取量达到历史活跃半小时中位数的 "+(count/base.median).toFixed(1)+" 倍");
  }
  for(const [rule,code] of [["BEHAVIOR_DOWNLOAD","download"],["BEHAVIOR_PAGED","paged"],["BEHAVIOR_DISTINCT","batch"]]){
    if(recent.some(r=>r.codes.includes(rule))){codes.push(code);reasons.push("同一接口已命中 5 分钟行为规则");}
  }
  const downloads=rows.filter(r=>r.download).length;
  const riskLevel:"high"|"medium"|"normal"=codes.length>=2||codes.some(c=>["habit","cross","batch","download"].includes(c))?"high"
    :codes.length===1||downloads>0||count>=20?"medium":"normal";
  const conclusion=reasons.length?reasons.join("；")
    :downloads>0?"近 2 小时执行 "+downloads+" 次下载，暂未触发高危异常，建议确认是否为常规导出"
    :count>=20?"近 30 分钟读取 "+count+" 个不同高敏值，建议核实业务用途"
    :"近 2 小时读取 "+total+" 个不同高敏值，当前未见明显偏离常态";
  return {agentId:latest.agentId,actor:latest.actor,at:latest.at,start:rows[0].at,codes,reasons,riskLevel,conclusion,count,total,endpoints,
    requests:rows.length,downloads,bytes:rows.reduce((n,r)=>n+r.bytes,0),
    baseline:base?{median:base.median,windows:base.windows,days:base.days}:null,
    businesses:[...new Set(rows.map(r=>r.business??"未归属"))],
    ips:[...new Set(rows.map(r=>r.ip).filter((v):v is string=>Boolean(v)))].slice(0,6),
    hosts:[...new Set(rows.map(r=>r.host).filter((v):v is string=>Boolean(v)))].slice(0,4),
    apis:[...new Set(rows.map(r=>r.api))].slice(0,12)};
}

export async function profiles(db:DB,now:number,agent=""){
  const start=new Date(now-120*minute);
  const rows=await db.$queryRaw<(Omit<Read,"business">&{businessId:string|null;host:string;observedPort:number;normalizedPath:string})[]>`
    SELECT v."agentId",v.actor,v."occurredAt" at,coalesce(i."logicalId",v."endpointId") endpoint,e."businessId",a.host,e."observedPort",e."normalizedPath",
      v.ip,e.method||' '||a.host||e."normalizedPath" api,v.hashes,v.sensitive,v.bytes,v.download,
      ARRAY(SELECT x->>'code' FROM jsonb_array_elements(v.alerts) x) AS codes
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    LEFT JOIN "ApiIdentity" i ON i.id=e.id
    WHERE v."identitySeen" AND v.actor LIKE 'act_%' AND (cardinality(v.hashes)>0 OR v.download)
      AND v."occurredAt">${start} AND v."occurredAt"<=${new Date(now)} AND v."httpStatus" BETWEEN 200 AND 299
      AND NOT a."inventoryExcluded" AND a.exposure<>'internal' AND e."resourceKind" IN ('api','file')
      AND (${agent}='' OR v."agentId"=${agent}) ORDER BY v."occurredAt"`;
  if(!rows.length)return [];
  const actors=[...new Set(rows.map(r=>r.actor))];
  const [businesses,bases,risks]=await Promise.all([
    db.businessSystem.findMany({select:{id:true,name:true,rules:true}})
      .then(list=>list.map(b=>({...b,rules:businessRule.array().safeParse(b.rules).data??[]}))),
    db.$queryRaw<Base[]>`
      WITH active AS (
        SELECT v."agentId",actor,date_bin('30 min',"occurredAt",timestamp '2000-01-01') AS bucket,
          count(DISTINCT h) AS amount
        FROM "ApiVisit" v CROSS JOIN LATERAL unnest(v.hashes) h
        WHERE "occurredAt">${new Date(now-7*day)} AND "occurredAt"<=${start}
          AND v."identitySeen" AND NOT v.incomplete AND NOT v.anonymous
          AND ${learningGate("actor",undefined,now)} AND v."trafficClass"='user' AND v."httpStatus" BETWEEN 200 AND 299
          AND NOT EXISTS (SELECT 1 FROM "ObservationRisk" r WHERE r.kind='reading'
            AND r."agentId"=v."agentId" AND r.subject=v.actor AND r.status IN ('open','confirmed','allowed')
            AND v."occurredAt" BETWEEN r."firstAt" AND r."lastAt")
          AND actor=ANY(${actors}::text[])
        GROUP BY 1,2,3)
      SELECT "agentId",actor,count(*)::int AS windows,count(DISTINCT (bucket+interval '8 hours')::date)::int AS days,
        percentile_cont(0.5) WITHIN GROUP(ORDER BY amount) AS median FROM active GROUP BY 1,2`,
    db.observationRisk.findMany({
      where:{kind:"reading",subject:{in:actors},lastAt:{gt:new Date(now-30*day)}},
      orderBy:{lastAt:"desc"},select:{id:true,agentId:true,subject:true,status:true},
    }),
  ]);
  const riskByKey=new Map<string,{id:string;status:string}>();
  for(const r of risks){
    const key=r.agentId+"/"+r.subject;
    if(!riskByKey.has(key))riskByKey.set(key,{id:r.id,status:r.status});
  }
  const groups=new Map<string,Read[]>();
  for(const r of rows){
    const id=assignEndpoint(r,businesses).id;
    const key=r.agentId+"/"+r.actor;
    const group=groups.get(key)??[];
    group.push({...r,business:businesses.find(b=>b.id===id)?.name??null});
    groups.set(key,group);
  }
  const reference=new Map(bases.map(b=>[b.agentId+"/"+b.actor,b]));
  const rank={high:0,medium:1,normal:2};
  return [...groups].map(([key,values])=>{
    const item=analyzeReads(values,reference.get(key),now);
    const linked=riskByKey.get(key);
    return {...item,riskId:linked?.id??null,riskStatus:linked?.status??null};
  }).sort((a,b)=>rank[a.riskLevel]-rank[b.riskLevel] || b.codes.length-a.codes.length || b.total-a.total);
}

type Sample={agentId:string;subject:string;remote:string;port:number;protocol:string;at:Date;first:Date;since:Date;
  tx:bigint;rx:bigint;groups:number;localPort:number;domain:string|null;process:string|null};
export function analyzeEgress(samples:Sample[],seen:boolean,related:string[],internal?:boolean){
  const r=samples[samples.length-1];
  const publicTarget=!(internal??internalHost(r.remote));
  const tcp=r.protocol==="TCP";
  const recent=samples.filter(s=>+s.at>+r.at-5*minute);
  const tx=recent.reduce((n,s)=>n+Number(s.tx),0);
  const codes:string[]=[];
  const reasons:string[]=[];
  const fresh=!seen && +r.at- +samples[0].first<5*minute;
  if(publicTarget && fresh){codes.push("new");reasons.push("保留期内首次观察到该公网目标与端口");}
  if(publicTarget && ![53,80,123,443].includes(r.port)){codes.push("port");reasons.push("非常用公网端口 "+r.port);}
  if(publicTarget && afterHours(r.first) && fresh){codes.push("night");reasons.push("首次活动位于北京时间 20:00 至次日 08:00");}
  if(tx>=50*1048576){codes.push("large");reasons.push("近 5 分钟窗口累计发送 "+(tx/1048576).toFixed(1)+" MiB");}
  // Window boundaries alone create a false one-minute rhythm. Require distinct TCP starts.
  const seq=samples.slice(-5);
  if(tcp && seq.every(s=>s.groups===1 && s.tx<65536n && +s.since===+s.first) &&
      new Set(seq.map(s=>s.localPort)).size>=4 && periodic(seq.map(s=>+s.first))){
    codes.push("period");reasons.push("至少 5 次独立短连接，间隔偏差在 15% 以内");
  }
  if(publicTarget && tcp && r.groups===1 && +r.at- +r.since>=30*minute){
    codes.push("long");reasons.push("同一 TCP 连接持续活跃超过 30 分钟");
  }
  if(publicTarget && tcp && related.length && (fresh || tx>=50*1048576)){
    codes.push("linked");reasons.push("同节点此前 30 分钟有敏感读取异常，仅时间相关，无法证明传输内容或发起主体");
  }
  return {codes,reasons,tx,confidence:tcp && (codes.includes("linked")||codes.includes("period")||codes.length>=3)?"medium":"low"};
}

async function record(db:DB,r:Risk,observe=false){
  const key=createHash("sha256").update(JSON.stringify([r.kind,r.agentId,r.subject,Math.floor(+r.lastAt/(60*minute))])).digest("hex");
  const prior=await db.observationRisk.findUnique({where:{key}});
  if(prior && ((prior.status!=="open"&&prior.status!=="observed") || (+prior.lastAt>=+r.lastAt && r.codes.every(c=>prior.codes.includes(c)))))return;
  if(!prior&&await db.observationRisk.findFirst({where:{agentId:r.agentId,kind:r.kind,subject:r.subject,status:"confirmed",lastAt:{gte:r.lastAt}},select:{id:true}}))return;
  const codes=[...new Set([...(prior?.codes??[]),...r.codes])];
  const old=prior?.evidence as Evidence|undefined;
  const evidence={...r.evidence,reason:[...new Set([...(old?.reason.split("；")??[]),r.evidence.reason].flatMap(s=>s.split("；")))].slice(0,12).join("；"),
    related:[...new Set([...(old?.related??[]),...(r.evidence.related??[])])].slice(0,8)};
  const status=observe&&prior?.status!=="open"?"observed":"open";
  if(!prior)await db.observationRisk.create({data:{...r,key,evidence,status}});
  else await db.observationRisk.updateMany({where:{key,status:prior.status},data:{lastAt:r.lastAt,codes,evidence,status}});
}

async function classifyPatterns(db:DB,now:number){
  await db.$executeRaw`
    WITH visits AS (
      SELECT v.id,v.ip,v."agentId",v."endpointId",v."clientType",v."httpStatus",v."occurredAt",
        lag(v."occurredAt") OVER (PARTITION BY v."agentId",v.ip,v."clientType",v."endpointId" ORDER BY v."occurredAt") prev
      FROM "ApiVisit" v WHERE v."occurredAt">${new Date(now-30*minute)} AND v."occurredAt"<=${new Date(now)}
        AND v.ip IS NOT NULL AND v."clientType" IN ('script','service','other')
        AND v."sourceBasis" IN ('peer','proxy') AND v."classReason"<>''
        AND v.predicted IN ('automation','unknown') AND NOT EXISTS (SELECT 1 FROM "TrafficOverride" o
          WHERE o."agentId"=v."agentId" AND o."endpointId"=v."endpointId" AND o."clientType"=v."clientType")
    ), regular AS (
      SELECT "agentId",ip,"clientType","endpointId" FROM visits GROUP BY 1,2,3,4
        HAVING count(*)>=6 AND min("occurredAt"-prev)>=interval '10 seconds'
          AND max("occurredAt"-prev)<=min("occurredAt"-prev)*1.15
    ), scan AS (
      SELECT "agentId",ip,"clientType" FROM visits WHERE "occurredAt">${new Date(now-5*minute)}
        GROUP BY 1,2,3 HAVING count(DISTINCT "endpointId")>=20 AND count(*) FILTER(WHERE "httpStatus" IN (403,404))>=count(*)*.8
    ), targets AS (
      SELECT v.id,CASE WHEN s.ip IS NOT NULL THEN 'scanner' ELSE 'scheduled' END category
      FROM visits v LEFT JOIN regular r USING("agentId",ip,"clientType","endpointId")
      LEFT JOIN scan s USING("agentId",ip,"clientType") WHERE r.ip IS NOT NULL OR s.ip IS NOT NULL)
    , changed AS (UPDATE "ApiVisit" v SET "trafficClass"=t.category,learnable=false,"classConfidence"='medium',
      "classReason"=CASE WHEN t.category='scanner' THEN '同来源 5 分钟访问至少 20 个接口且至少 80% 返回 403 或 404'
        ELSE '同来源、客户端和接口半小时内至少 6 次等间隔访问，间隔偏差不超过 15%' END
    FROM targets t WHERE v.id=t.id AND v."trafficClass"<>t.category RETURNING v."agentId",v."occurredAt")
    INSERT INTO "BaselineRecheck" ("agentId",at,scope)
    SELECT DISTINCT "agentId",date_bin('5 minutes',"occurredAt",timestamp '2000-01-01'),'api'
    FROM changed WHERE "occurredAt"<(SELECT max(at)+interval '5 minutes' FROM "BaselineSample")
    ON CONFLICT DO NOTHING`;
}

export async function analyzeObservations(now=Date.now()){
  await prisma.$transaction(async db=>{
    const [lock]=await db.$queryRaw<{ok:boolean}[]>`SELECT pg_try_advisory_xact_lock(48151726) AS ok`;
    if(!lock.ok)return;
    await classifyHealthChecks(db,new Date(now-30*minute),new Date(now));
    await classifyPatterns(db,now);
    const actors=await profiles(db,now);
    for(const a of actors){
      if(!a.codes.length || +a.at<now-5*minute)continue;
      await record(db,{kind:"reading",subject:a.actor,agentId:a.agentId,firstAt:a.start,lastAt:a.at,codes:a.codes,
        evidence:{reason:a.reasons.join("；"),details:[a.businesses.join("、"),"近 30 分钟 "+a.endpoints+" 个接口 · "+a.count+" 个不同高敏值",...a.apis],confidence:"medium"}});
      await db.apiVisit.updateMany({where:{agentId:a.agentId,actor:a.actor,learnable:true,occurredAt:{gte:a.start,lte:a.at}},data:{learnable:false}});
    }
    const since=new Date(now-60*minute);
    const scope=await egressScope(db);
    const samples=await db.egressSample.findMany({where:{...scope.samples,at:{gte:since,lte:new Date(now)}},orderBy:{at:"asc"}});
    if(!samples.length)return;
    const rules=await activeMarks(db);
    const bases=await outboundBases(db,now);
    const prior=await db.$queryRaw<{agentId:string;subject:string}[]>`SELECT DISTINCT "agentId",subject FROM "EgressSample"
      WHERE at<${since} AND at>${new Date(now-7*day)} AND subject=ANY(${[...new Set(samples.map(s=>s.subject))]}::text[])`;
    const seen=new Set(prior.map(v=>v.agentId+"/"+v.subject));
    const allowed=new Set((await db.egressAllow.findMany({where:{until:{gt:new Date(now)}}})).map(v=>v.agentId+"/"+v.subject));
    const signals=await db.observationRisk.findMany({where:{kind:"reading",lastAt:{gt:new Date(now-35*minute)},status:{in:["open","confirmed"]}}});
    const mature=new Set((await db.$queryRaw<{agentId:string}[]>`
      SELECT "agentId" FROM "FlowWindow" WHERE at>${new Date(now-7*day)} AND skipped=0 AND omitted=0
      GROUP BY 1 HAVING count(DISTINCT (at+interval '8 hours')::date)>=3 AND count(*)>=12`).map(n=>n.agentId));
    const known=new Set((await db.baselineObject.findMany({where:{kind:"network",control:{path:["mode"],equals:"known"}},
      select:{agentId:true,subject:true}})).map(o=>o.agentId+"/"+o.subject));
    const grouped=new Map<string,Sample[]>();
    for(const s of samples){
      const k=s.agentId+"/"+s.subject;
      if(allowed.has(k))continue;
      const arr=grouped.get(k)??[];arr.push(s);grouped.set(k,arr);
    }
    for(const [key,group] of grouped){
      const r=group[group.length-1];
      if(+r.at<now-5*minute)continue;
      const start=group.find(s=>+s.at>+r.at-5*minute)!.first;
      const nearby=signals.filter(s=>s.agentId===r.agentId&&s.lastAt<=start&&+s.lastAt>=+start-30*minute)
        .sort((a,b)=>+b.lastAt- +a.lastAt).slice(0,8);
      const related=nearby.map(s=>s.id);
      const info=peerInfo(rules,r);
      const result=analyzeEgress(group,seen.has(key),related,info.internal);
      const base=bases.get(key);
      if(base&&volumeDeviation(result.tx,base)){
        result.codes.push("surge");
        result.reasons.push("近 5 分钟外发至少 5 MiB，达到历史中位数的 4 倍以上（"+Math.round(base.median)+" B · "+base.windows+" 个窗口）");
      }
      if(r.protocol==="TCP"&&related.length&&(result.codes.includes("large")||result.codes.includes("surge"))&&!result.codes.includes("linked")){
        result.codes.push("sequence");
        result.reasons.push("同节点近 30 分钟有敏感读取异常，随后发送量升高，仅为时间关联");
      }
      if(!result.codes.length)continue;
      const observe=result.codes.every(c=>c==="new"||c==="night")&&
        (!mature.has(r.agentId)||info.mark?.trust==="known"||known.has(key));
      if(observe)result.reasons.push(mature.has(r.agentId)?"已知依赖，仅观察":"学习期首次出现，仅观察");
      await record(db,{kind:"egress",subject:r.subject,agentId:r.agentId,firstAt:group[0].first,lastAt:r.at,codes:result.codes,
        evidence:{reason:result.reasons.join("；"),related:result.codes.some(c=>c==="linked"||c==="sequence")?related:[],
          details:[...(result.codes.some(c=>c==="linked"||c==="sequence")?nearby.map(s=>
            "敏感读取线索早于发送窗口约 "+Math.ceil((+start- +s.lastAt)/minute)+" 分钟 · 无主体或内容同一性证明"):[]),
          ...(info.mark?["对端标记 "+info.mark.name+" · "+info.mark.trust]:[]),r.protocol==="TCP"?"已观察本机发起握手":"依据 UDP 首包推测方向",
          "本机端口 "+r.localPort+" · 近 5 分钟发送 "+result.tx+" B","DNS "+(r.domain??"未知")+" · 进程 "+(r.process??"未知")],
          confidence:result.confidence}},observe);
    }
  },{timeout:15000});
}
