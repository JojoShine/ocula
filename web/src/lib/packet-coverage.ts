import {isIP} from "node:net";
import prisma from "./prisma";
import {captureScope} from "./unified-overlap";
import {desiredPolicy} from "./agent-policy";
import {reportingCatalog,reportingPolicy} from "./agent-reporting";
import {packetAgent,packetScope} from "./risk-packet";
import {ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "./fact-eligibility";

type Status="ready"|"logs"|"waiting"|"off";
export type PacketStatus={status:Status;reason:string;related?:{id:string;host:string}};
type Member={id:string;logicalId:string;host:string;method:string;normalizedPath:string;observedPort:number;
  exposure:string;network:string[];logs:boolean;pending:boolean;expired:boolean};
const rank={ready:4,waiting:3,off:2,logs:1};

// A fallback IP does not establish Host. Offer a separate navigation target only for a
// single configured domain on the same Agent/listener, with observations on both sides.
async function relatedDomains(assetId:string,ip:string,nodes:(Parameters<typeof captureScope>[0]&{id:string})[]){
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
    WHERE s."observedPort"=0 AND d."observedPort" IN (0,b.port)
      AND EXISTS (SELECT FROM "ApiVisit" v WHERE v."endpointId"=s.id AND v."agentId"=b.agent
        AND EXISTS (SELECT FROM unnest(v."observedBy") src WHERE src LIKE 'log:%'))
      AND EXISTS (SELECT FROM "ApiVisit" v WHERE v."endpointId"=d.id AND v."agentId"=b.agent AND 'network'=ANY(v."observedBy"))
    GROUP BY s.id HAVING count(DISTINCT d."logicalId")=1`;
  for(const row of rows)links.set(row.src,{id:row.id,host:row.host});
  return links;
}

export async function packetCoverage(assetId:string,physical:boolean,filter:string|null){
  const now=new Date();
  // Aggregate metadata only. No samples, headers or bodies are decrypted for a list.
  const [members,nodes,catalog,samples,evidence]=await Promise.all([
    prisma.$queryRaw<Member[]>`
      SELECT i.id,i."logicalId",a.host,a.exposure,i.method,i."normalizedPath",i."observedPort",
        ARRAY(SELECT DISTINCT v."agentId" FROM "ApiVisit" v WHERE v."endpointId"=i.id AND 'network'=ANY(v."observedBy")) network,
        EXISTS(SELECT FROM "ApiVisit" v WHERE v."endpointId"=i.id AND EXISTS
          (SELECT FROM unnest(v."observedBy") src WHERE src LIKE 'log:%')) logs,
        EXISTS(SELECT FROM "EndpointSample" s WHERE s."endpointId"=i.id AND s."expiresAt">${now} AND s.ciphertext IS NULL) pending,
        EXISTS(SELECT FROM "EndpointSample" s WHERE s."endpointId"=i.id AND s."expiresAt"<=${now} AND s.ciphertext IS NOT NULL) expired
      FROM "ApiIdentity" i JOIN "Asset" a ON a.id=i."assetId" WHERE i."assetId"=${assetId} AND NOT a."inventoryExcluded"`,
    prisma.agentNode.findMany({where:{status:"active",mode:"unified"},
      select:{id:true,statsJson:true,logCollection:true,samplePackets:true,collectionPolicy:true}}),
    reportingCatalog(prisma),
    prisma.endpointSample.findMany({where:{endpoint:{assetId},ciphertext:{not:null},expiresAt:{gt:now},agent:{samplePackets:true}},
      select:{endpointId:true,agentId:true}}),
    prisma.factEvidence.findMany({where:{...RISK_EVIDENCE_WHERE,
      fact:{...ELIGIBLE_FACT_WHERE,assetId,source:{in:["passive_traffic","both"]}},
      maskedRequestJson:{path:["packetSnapshot"],equals:true},AND:{maskedRequestJson:{path:["businessSnapshot"],equals:true}},
      vault:{is:{OR:[{expiresAt:null},{expiresAt:{gt:now}}]}}},
      select:{fact:{select:{endpointId:true}},agentId:true}}),
  ]);
  const related=members.length?await relatedDomains(assetId,members[0].host,nodes):new Map<string,{id:string;host:string}>();
  const policies=await Promise.all(nodes.map(async node=>{
    const config=await reportingPolicy(prisma,node.collectionPolicy,catalog);
    const packets=config?.packets??packetAgent(node.id);
    const scopes=packets?(config?.scopes??catalog.flatMap(c=>c.scopes)):[];
    return {id:node.id,sample:node.samplePackets,packets,paused:config?.revision==="paused",
      scopes:desiredPolicy(node.collectionPolicy).network&&process.env.OCULA_VAULT_KEY?.trim()?scopes:[]};
  }));
  const stored=new Set(samples.map(s=>s.endpointId+":"+s.agentId));
  for(const e of evidence)if(e.fact.endpointId&&e.agentId)stored.add(e.fact.endpointId+":"+e.agentId);
  function classify(m:Member):PacketStatus {
    const allowed=policies.filter(p=>packetScope(p.scopes,m.host,m.normalizedPath,m.observedPort));
    if(m.exposure!=="internal"&&allowed.some(p=>stored.has(m.id+":"+p.id)))return {status:"ready",reason:"有有效报文，可按需展开。"};
    if(!m.network.length&&m.logs)return {status:"logs",reason:"只有日志摘要，未匹配到同一请求的旁路报文。",related:related.get(m.id)};
    if(m.exposure!=="internal"&&m.network.length&&m.network.every(id=>policies.some(p=>p.id===id&&!p.packets&&!p.paused)))
      return {status:"off",reason:"已观测旁路访问，采集节点未开启「风险原文补传」。请在 Agent 管理 → 采集设置 → 报文上报中授权业务，普通访问还需开启采样。"};
    if(m.exposure==="internal"||!allowed.length)return {status:"off",reason:"不在当前授权报文范围，请核对业务路径、端口和节点设置。"};
    if(!allowed.some(p=>p.sample&&(!m.network.length||m.network.includes(p.id))))return {status:"off",reason:"对应节点未开启普通采样或未授权该路径。"};
    return {status:"waiting",reason:m.pending?"已请求补传，等待 Agent 返回报文。":m.expired?"原样本已过期，等待新请求。":
      m.network.length?"已观测旁路访问，等待可配对、可解析且符合采样条件的新请求。":"暂未观测到可采样的旁路请求。"};
  }
  const states=new Map<string,PacketStatus>();
  for(const m of members){
    const key=physical?m.id:m.logicalId;
    const state=classify(m),prior=states.get(key);
    if(!prior||rank[state.status]>rank[prior.status])states.set(key,state);
  }
  const counts={total:states.size,ready:0,logs:0,waiting:0,off:0,related:0};
  const ids:string[]=[];
  for(const [id,s] of states){
    counts[s.status]++;
    if(s.related)counts.related++;
    if(filter===s.status||(filter==="related"&&s.related))ids.push(id);
  }
  return {counts,states,ids:filter?ids:undefined};
}
