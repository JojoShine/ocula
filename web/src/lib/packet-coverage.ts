import {healthEndpoint} from "./endpoint-kind";
import {isIP} from "node:net";
import {Prisma} from "@prisma/client";
import prisma from "./prisma";
import {captureScope} from "./unified-overlap";
import {desiredPolicy} from "./agent-policy";
import {scopeInventory} from "./asset-scope";
import {businessRule} from "./business";
import {reportingOptions,reportingPolicy,reportingStats} from "./agent-reporting";
import {portState} from "./agent-ports";
import {canApprove,covered,resolveProxyRoute,under} from "./proxy-routes";
import {packetAgent,packetScope} from "./risk-packet";
import {ACTIONABLE_FACT_WHERE,ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "./fact-eligibility";

type Status="ready"|"logs"|"waiting"|"off";
type ProxyState={port:number;network:string;authorization:string;sample:boolean};
type Route=ProxyState & {id:string;host:string;backendPrefix:string;publicPrefix:string;
  monitors:{host:string;port:number;kind:string;path:string}[]};
export type PacketStatus={status:Status;reason:string;related?:{id:string;host:string};
  proxy?:ProxyState & {entry:string;path:string;observed:boolean;logs:boolean}};
type Member={businessId:string|null;id:string;logicalId:string;host:string;method:string;normalizedPath:string;observedPort:number;
  exposure:string;network:string[];logs:boolean;pending:boolean;expired:boolean;routeIds:string[]};
const rank={ready:4,waiting:3,off:2,logs:1};

// A configured public prefix describes a possible path. Only a visit with this route ID proves it.
export function proxyStatus(m:Pick<Member,"host"|"normalizedPath"|"observedPort"|"routeIds"|"logs"|"pending"|"expired">,
  routes:Route[],ready:boolean):PacketStatus|undefined {
  if(m.observedPort)return;
  const matches=routes.filter(r=>r.host===m.host && under(m.normalizedPath,r.publicPrefix));
  if(matches.length!==1)return;
  const r=matches[0];
  const suffix=m.normalizedPath.slice(r.publicPrefix.length);
  const path=r.backendPrefix==="/"?suffix||"/":r.backendPrefix+suffix;
  if(!resolveProxyRoute([{...r,approved:false}],m.host,r.port,path,path))return;
  const entries=new Set(r.monitors.filter(t=>t.host===m.host && under(m.normalizedPath,t.path.replace(/\/$/,"")||"/"))
    .map(t=>t.kind+"://"+t.host+":"+t.port));
  const proxy={entry:entries.size===1?[...entries][0]:m.host,path,port:r.port,logs:m.logs,
    observed:m.routeIds.includes(r.id),network:r.network,authorization:r.authorization,sample:r.sample};
  if(ready)return {proxy,status:"ready",reason:"有有效报文，可按需展开。"};
  if(r.network!=="采集中")return {proxy,status:"off",reason:"后端端口 "+r.port+" · "+r.network+"，请核对 Agent 的 HTTP 端口管理。"};
  if(r.authorization!=="已授权")return {proxy,status:"off",reason:"反代报文授权"+r.authorization+"，请核对业务映射与 Agent 授权。"};
  if(!r.sample)return {proxy,status:"off",reason:"未开启普通采样，仍可按授权留存风险报文。"};
  return {proxy,status:"waiting",reason:m.pending?"已请求补传，等待 Agent 返回报文。":m.expired?"原样本已过期，等待新业务请求。":
    proxy.observed?"已观测反代访问，等待符合采样条件的新请求。":"等待新业务请求，尚未观测到此接口命中当前映射。"};
}

// A fallback IP does not establish Host. Offer a separate navigation target only for a
// single configured domain on the same Agent/listener, with observations on both sides.
async function relatedDomains(assetId:string,ip:string,nodes:(Parameters<typeof captureScope>[0]&{id:string})[],pageIds?:string[]){
  const links=new Map<string,{id:string;host:string}>();
  if(!isIP(ip))return links;
  const bindings=nodes.flatMap(node=>{
    const scope=captureScope(node);
    if(scope?.fallbackIp!==ip||scope.hosts.length!==1||isIP(scope.hosts[0]))return [];
    return [{agent:node.id,port:scope.port,host:scope.hosts[0]}];
  });
  if(!bindings.length)return links;
  const rows=await prisma.$queryRaw<{src:string;id:string;host:string}[]>`
    WITH bindings AS (SELECT * FROM jsonb_to_recordset(${JSON.stringify(bindings)}::jsonb)
      AS b(agent text,port int,host text))
    SELECT s.id src,min(d."logicalId") id,min(a.host) host
    FROM bindings b JOIN "Asset" a ON a.host=b.host AND NOT a."inventoryExcluded" AND a.exposure<>'internal'
    JOIN "ApiRouteMap" m ON m."assetId"=a.id AND m.nodes @> jsonb_build_array(jsonb_build_object('agentId',b.agent,'port',b.port))
    JOIN "ApiIdentity" d ON d."assetId"=a.id AND d.scope=-1
    JOIN "ApiMember" s ON s."assetId"=${assetId} AND s.method=d.method AND s."normalizedPath"=d."normalizedPath"
    WHERE ${pageIds?Prisma.sql`s.id=ANY(${pageIds}::text[]) AND`:Prisma.empty} s."observedPort"=0 AND d."observedPort" IN (0,b.port)
      AND EXISTS (SELECT FROM "ApiVisit" v WHERE v."endpointId"=s.id AND v."agentId"=b.agent
        AND EXISTS (SELECT FROM unnest(v."observedBy") src WHERE src LIKE 'log:%'))
      AND EXISTS (SELECT FROM "ApiVisit" v WHERE v."endpointId"=d.id AND v."agentId"=b.agent AND 'network'=ANY(v."observedBy"))
    GROUP BY s.id HAVING count(DISTINCT d."logicalId")=1`;
  for(const row of rows)links.set(row.src,{id:row.id,host:row.host});
  return links;
}

function inventorySource(physical:boolean){
  // Physical lists already have unique endpoint IDs. Skip logical grouping and its visit lookups.
  return physical?Prisma.sql`(SELECT id,id AS "logicalId","assetId",method,"normalizedPath","observedPort"
    FROM "ApiEndpoint" WHERE "resourceKind"='api')`:Prisma.sql`"ApiIdentity"`;
}

const systemsQuery=()=>prisma.businessSystem.findMany({select:{id:true,name:true,rules:true},orderBy:{id:"asc"}});
function matchSystems(systems:Awaited<ReturnType<typeof systemsQuery>>){
  return systems.map(s=>({...s,rules:businessRule.array().safeParse(s.rules).data??[]}));
}

function byUsage<T extends {method:string;normalizedPath:string}>(members:T[],usage:string){
  return usage==="all"?members:members.filter(e=>healthEndpoint(e)===(usage==="health"));
}

// Business filters need the inventory identities, not the visit history or the packet vault.
export async function inventoryScope(assetId:string,physical:boolean,business:string,path:string,usage="all"){
  const [members,systems]=await Promise.all([
    prisma.$queryRaw<Pick<Member,"id"|"logicalId"|"businessId"|"host"|"method"|"normalizedPath"|"observedPort">[]>`
      SELECT i.id,i."logicalId",ep."businessId",a.host,i.method,i."normalizedPath",i."observedPort"
      FROM ${inventorySource(physical)} i JOIN "ApiEndpoint" ep ON ep.id=i.id JOIN "Asset" a ON a.id=i."assetId"
      WHERE i."assetId"=${assetId} AND NOT a."inventoryExcluded"`,
    systemsQuery(),
  ]);
  const scope=scopeInventory(byUsage(members,usage),matchSystems(systems),business,path);
  return {businesses:scope.businesses,ids:business||path||scope.rows.length!==members.length?scope.rows.map(m=>m.logicalId):undefined};
}

export async function packetCoverage(assetId:string,physical:boolean,filter:string|null,business="",path="",pageIds?:string[],usage="all"){
  const now=new Date();
  const inventory=inventorySource(physical);
  const limit=pageIds?{endpointId:{in:pageIds}}:{};
  // Aggregate metadata only. No samples, headers or bodies are decrypted for a list.
  const [members,nodes,systems,samples,evidence,risks]=await Promise.all([
    prisma.$queryRaw<Member[]>`
      SELECT i.id,i."logicalId",ep."businessId",a.host,a.exposure,i.method,i."normalizedPath",i."observedPort",
        coverage.network,coverage.logs,coverage."routeIds",
        EXISTS(SELECT FROM "EndpointSample" s WHERE s."endpointId"=i.id AND s."expiresAt">${now} AND s.ciphertext IS NULL) pending,
        EXISTS(SELECT FROM "EndpointSample" s WHERE s."endpointId"=i.id AND s."expiresAt"<=${now} AND s.ciphertext IS NOT NULL) expired
      FROM ${inventory} i JOIN "ApiEndpoint" ep ON ep.id=i.id JOIN "Asset" a ON a.id=i."assetId"
      CROSS JOIN LATERAL (
        SELECT coalesce(array_agg(DISTINCT "agentId") FILTER (WHERE 'network'=ANY("observedBy")),'{}') network,
          coalesce(array_agg(DISTINCT "proxyRouteId") FILTER (WHERE "proxyRouteId" IS NOT NULL),'{}') "routeIds",
          coalesce(bool_or(EXISTS (SELECT FROM unnest("observedBy") src WHERE src LIKE 'log:%')),false) logs
        FROM (SELECT DISTINCT "agentId","observedBy","proxyRouteId" FROM "ApiVisit" WHERE "endpointId"=i.id) sources
      ) coverage
      WHERE i."assetId"=${assetId} AND NOT a."inventoryExcluded"
        ${pageIds?Prisma.sql`AND i.id=ANY(${pageIds}::text[])`:Prisma.empty}`,
    prisma.agentNode.findMany({where:{status:"active",mode:"unified"},
      select:{id:true,lastHeartbeatAt:true,statsJson:true,logCollection:true,samplePackets:true,collectionPolicy:true}}),
    systemsQuery(),
    prisma.endpointSample.findMany({where:{...limit,endpoint:{assetId},ciphertext:{not:null},expiresAt:{gt:now},agent:{samplePackets:true}},
      select:{endpointId:true,agentId:true}}),
    prisma.factEvidence.findMany({where:{...RISK_EVIDENCE_WHERE,
      fact:{...ELIGIBLE_FACT_WHERE,...limit,assetId,source:{in:["passive_traffic","both"]}},
      maskedRequestJson:{path:["packetSnapshot"],equals:true},AND:{maskedRequestJson:{path:["businessSnapshot"],equals:true}},
      vault:{is:{OR:[{expiresAt:null},{expiresAt:{gt:now}}]}}},
      select:{fact:{select:{endpointId:true}},agentId:true}}),
    pageIds?[]:prisma.riskFact.findMany({where:{...ACTIONABLE_FACT_WHERE,assetId},select:{endpointId:true},distinct:["endpointId"]}),
  ]);
  const catalog=reportingOptions(systems);
  const scope=scopeInventory(byUsage(members,usage),matchSystems(systems),business,path);
  const risky=new Set(risks.map(r=>r.endpointId));
  const riskIds=new Set<string>();
  const host=members[0]?.host;
  const related=host?await relatedDomains(assetId,host,nodes,pageIds):new Map<string,{id:string;host:string}>();
  const routes=host?await prisma.proxyRoute.findMany({where:{host},
    include:{business:{select:{rules:true,monitors:{where:{host,paused:false,kind:{in:["http","https"]}},
      select:{host:true,kind:true,port:true,path:true}}}}}}):[];
  const mappings:Route[]=[];
  const policies=await Promise.all(nodes.map(async node=>{
    const config=await reportingPolicy(prisma,node.collectionPolicy,catalog);
    const assigned=routes.filter(r=>r.agentId===node.id && covered(r,r.business.rules));
    if(assigned.length){
      const state=portState(node);
      const applied=reportingStats.safeParse(node.statsJson).data?.reporting.revision;
      for(const r of assigned){
        const approved=config?.packets && config.revision===r.packetRevision && canApprove(r,node.collectionPolicy,config.revision);
        mappings.push({...r,monitors:r.business.monitors,sample:node.samplePackets,
          network:!state.online?"节点离线":!state.enabled?"网络采集已关闭":!state.running?"采集未运行":
            state.pending.includes(r.port)?"端口变更中":state.ports.includes(r.port)?"采集中":"端口未启用",
          authorization:!approved?"未授权":applied===config.revision?"已授权":"待同步"});
      }
    }
    const packets=config?.packets??packetAgent(node.id);
    const scopes=packets?(config?.scopes??catalog.flatMap(c=>c.scopes)):[];
    return {id:node.id,sample:node.samplePackets,packets,paused:config?.revision==="paused",
      scopes:desiredPolicy(node.collectionPolicy).network&&process.env.OCULA_VAULT_KEY?.trim()?scopes:[]};
  }));
  const stored=new Set(samples.map(s=>s.endpointId+":"+s.agentId));
  for(const e of evidence)if(e.fact.endpointId&&e.agentId)stored.add(e.fact.endpointId+":"+e.agentId);
  function classify(m:Member):PacketStatus {
    const allowed=policies.filter(p=>packetScope(p.scopes,m.host,m.normalizedPath,m.observedPort));
    const ready=m.exposure!=="internal"&&allowed.some(p=>stored.has(m.id+":"+p.id));
    const mapped=m.exposure!=="internal" && proxyStatus(m,mappings,ready);
    if(mapped)return mapped;
    if(ready)return {status:"ready",reason:"有有效报文，可按需展开。"};
    if(!m.network.length&&m.logs)return {status:"logs",reason:"只有日志摘要，未匹配到同一请求的旁路报文。",related:related.get(m.id)};
    if(m.exposure!=="internal"&&m.network.length&&m.network.every(id=>policies.some(p=>p.id===id&&!p.packets&&!p.paused)))
      return {status:"off",reason:"已观测旁路访问，采集节点未开启「风险原文补传」。请在 Agent 管理 → 采集设置 → 报文上报中授权业务，普通访问还需开启采样。"};
    if(m.exposure==="internal"||!allowed.length)return {status:"off",reason:"不在当前授权报文范围，请核对业务路径、端口和节点设置。"};
    if(!allowed.some(p=>p.sample&&(!m.network.length||m.network.includes(p.id))))return {status:"off",reason:"对应节点未开启普通采样或未授权该路径。"};
    return {status:"waiting",reason:m.pending?"已请求补传，等待 Agent 返回报文。":m.expired?"原样本已过期，等待新请求。":
      m.network.length?"已观测旁路访问，等待可配对、可解析且符合采样条件的新请求。":"暂未观测到可采样的旁路请求。"};
  }
  const states=new Map<string,PacketStatus>();
  for(const m of scope.rows){
    const key=physical?m.id:m.logicalId;
    if(risky.has(m.id))riskIds.add(key);
    const state=classify(m),prior=states.get(key);
    if(!prior||rank[state.status]>rank[prior.status])states.set(key,state);
  }
  const counts={total:states.size,ready:0,logs:0,waiting:0,off:0,related:0};
  const ids:string[]=[];
  for(const [id,s] of states){
    counts[s.status]++;
    if(s.related)counts.related++;
    if(!filter||filter===s.status||(filter==="related"&&s.related))ids.push(id);
  }
  return {counts,states,ids:filter||business||path||scope.rows.length!==members.length?ids:undefined,businesses:scope.businesses,riskCount:riskIds.size};
}
