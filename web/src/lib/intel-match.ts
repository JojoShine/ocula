import { egressScope } from "./egress-scope";
import {createHash} from "node:crypto";
import {z} from "zod";
import prisma from "./prisma";
import {webSource} from "./review-sources";
import {businessVisit} from "./health-checks";
import {names,urlIndicators,type Feed} from "./intel-formats";

const count=z.number().int().min(0).max(1_000_000);
export const scan=z.object({
  at:z.number().int().positive().safe(),scanned:count,skipped:count,errors:count,yara:z.boolean(),
  files:z.array(z.object({name:z.string().min(1).max(96).regex(/^[^/\u0000-\u001f]+$/),sha256:z.string().regex(/^[a-f0-9]{64}$/),
    matches:z.array(z.enum(["Ocula_Mining_Client","Ocula_Ransom_Note"])).max(2).optional()})).max(160)
});

export const landing=scan.extend({watched:count,files:scan.shape.files.max(32)});
type Origin={host:string;ip:string;basis:string;direct:boolean};
type Finding={origin?:Origin;agentId:string;asset:string;kind:"malware"|"intel"|"landed"|"inbound"|"url";subject:string;at:Date;details:string[]};
async function record(f:Finding){
  const {agentId,kind,subject,at,asset,details}=f;
  const key=createHash("sha256").update(JSON.stringify([kind,agentId,subject])).digest("hex");
  const evidence={reason:asset,details,...(f.origin&&{origin:f.origin})};
  const existing=await prisma.observationRisk.findUnique({where:{key},select:{lastAt:true}});
  if(existing&&existing.lastAt>=at)return;
  await prisma.observationRisk.upsert({where:{key},create:{key,agentId,kind,subject,codes:[],firstAt:at,lastAt:at,evidence},update:{lastAt:at,evidence}});
}

export async function correlate(now=Date.now()){
  const since=new Date(now-10*60000);
  const active=await prisma.intelSource.findMany({where:{count:{gt:0},version:{not:null}},select:{id:true,version:true}});
  const scans=await prisma.intelScan.findMany({where:{at:{gte:since}}});
  const nodes=await prisma.agentNode.findMany({where:{status:"active",mode:"unified"},select:{id:true,name:true,collectionPolicy:true}});
  const agents=new Map(nodes.map(n=>[n.id,n]));
  for(const sample of scans){
    const node=agents.get(sample.agentId);
    const policy=node?.collectionPolicy as {host?:boolean;security?:boolean}|null;
    if(!node||!policy?.security||!policy.host)continue;
    const {files}=scan.parse(sample.sample);
    await matchFiles(node,"malware",files,sample.at,active);
  }
  await prisma.intelScan.deleteMany({where:{at:{lt:new Date(now-86400000)}}});
  if(!active.length)return;
  await matchInbound(since,new Date(now),agents);
  // Network flows match hosts only. Never infer a URL or a successful download from a flow.
  const scope=await egressScope(prisma);
  const hits=await prisma.$queryRaw<{agentId:string;remote:string;port:number;at:Date;process:string|null;value:string;feed:Feed;label:string}[]>`
    SELECT DISTINCT ON (e."agentId",i.value,i.feed) e."agentId",e.remote,e.port,e.at,e.process,i.value,i.feed,i.label
    FROM "EgressSample" e CROSS JOIN LATERAL (VALUES ('ip',e.remote),('endpoint',e.remote||':'||e.port),('domain',lower(rtrim(e.domain,'.')))) v(kind,value)
    JOIN "IntelIndicator" i ON i.kind=v.kind AND i.value=v.value
    JOIN "IntelSource" s ON s.id=i.feed AND s.version=i.version
    WHERE ${scope.sql} AND e.at>=${since} AND e.at<=${new Date(now)}
    ORDER BY e."agentId",i.value,i.feed,e.at DESC`;
  for(const h of hits){
    const node=agents.get(h.agentId);
    if(!node)continue;
    await record({agentId:node.id,kind:"intel",asset:node.name,at:h.at,subject:names[h.feed]+" · "+h.value,
      details:[h.label,h.remote+":"+h.port,"进程 "+(h.process??"未知"),"仅匹配外联目标，未确认恶意下载或感染"]});
  }
}

type Node={id:string;name:string};
export async function matchFiles(node:Node,kind:"malware"|"landed",files:z.infer<typeof scan>["files"],at:Date,
  active?:{id:string;version:string|null}[]){
  if(!files.length)return;
  active??=await prisma.intelSource.findMany({where:{count:{gt:0},version:{not:null}},select:{id:true,version:true}});
  const hits=active.length?await prisma.intelIndicator.findMany({where:{kind:"sha256",value:{in:files.map(f=>f.sha256)},
    OR:active.map(a=>({feed:a.id,version:a.version!}))}}):[];
  for(const file of files){
    const details=hits.filter(x=>x.value===file.sha256).map(x=>names[x.feed as Feed]+" · "+x.label);
    for(const match of file.matches??[])details.push("YARA · "+(match==="Ocula_Mining_Client"?"挖矿客户端特征":"勒索提示文本特征"));
    if(details.length)await record({agentId:node.id,kind,asset:node.name,subject:file.name+" · SHA-256 "+file.sha256,at,details});
  }
}

async function matchInbound(since:Date,now:Date,nodes:Map<string,Node>){
  // A listed endpoint describes a destination. Only its IP can be compared with an inbound peer.
  const hits=await prisma.$queryRaw<(Origin&{agentId:string;at:Date;feed:Feed;label:string;kind:string})[]>`
    SELECT DISTINCT ON (v."agentId",a.host,v.ip,i.feed) v."agentId",a.host,v.ip,v."sourceBasis" basis,
      (v."peerIp"=v.ip AND v."proxyRouteId" IS NULL) IS TRUE AS direct,v."occurredAt" AS at,i.feed,i.kind,i.label
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    JOIN "IntelIndicator" i ON i.kind IN ('ip','endpoint') AND v.ip=CASE WHEN i.kind='ip' THEN i.value ELSE split_part(i.value,':',1) END
    JOIN "IntelSource" s ON s.id=i.feed AND s.version=i.version
    WHERE v."occurredAt" BETWEEN ${since} AND ${now} AND v."sourceBasis" IN ('peer','proxy')
      AND NOT a."inventoryExcluded" AND ${businessVisit}
    ORDER BY v."agentId",a.host,v.ip,i.feed,v."occurredAt" DESC`;
  for(const {agentId,at,feed,kind,label,host,ip,basis,direct} of hits){
    const node=nodes.get(agentId),source=webSource(host,ip,basis,direct);
    if(!node||!source||source.mode==="protected"||source.mode==="unverified")continue;
    await record({agentId,asset:node.name,kind:"inbound",at,subject:host+" · "+ip+" · "+names[feed],
      origin:{host,ip,basis,direct},details:[label,kind==="endpoint"?"仅关联情报端点的 IP，未匹配端口":"仅关联来源 IP","未确认攻击"]});
  }
}

// Discard the URL as soon as we have an index key. Never resolve or fetch a submitted link.
export function requestLinks(raw:{queryString?:string;requestBody?:string}){
  const links=new Map<string,string>();
  const body=raw.requestBody?.slice(0,32768)??"";
  const query=raw.queryString?.slice(0,16384)??"";
  for(const part of [query,body]){
    if(!/(?:http|ws)s?(?:%3a|:)/i.test(part))continue;
    const text=part.replace(/\\\//g,"/");
    const values=part===query||(/^[^{}\s&=]+=/.test(text))?[...new URLSearchParams(text).values()]:[text];
    for(const value of values){
      for(const [url] of value.matchAll(/(?:http|\bws)s?:\/\/[^\s<>"'\\]+/gi)){
        if(url.length>4096)continue;
        try{
          const [host,hash]=urlIndicators(url,true);
          links.set(hash.value,host.value);
          if(links.size>=8)return links;
        }catch{ /* Ignore malformed links in request data. */ }
      }
    }
  }
  return links;
}

export async function matchLinks(agentId:string,links:Map<string,Map<string,string>>){
  if(!links.size)return;
  const keys=new Set<string>();
  for(const row of links.values())for(const [hash,host] of row){keys.add(hash);keys.add(hash.slice(0,3));keys.add(host)}
  const indicators=await prisma.$queryRaw<{kind:string;value:string;feed:Feed;label:string}[]>`
    SELECT i.kind,i.value,i.feed,i.label FROM "IntelIndicator" i JOIN "IntelSource" s ON s.id=i.feed AND s.version=i.version
    WHERE i.kind IN ('ip','domain','urlsha','urlset') AND i.value=ANY(${[...keys]}::text[])`;
  if(!indicators.length)return;
  const visits=await prisma.$queryRaw<(Omit<Origin,"ip">&{ip:string|null;id:string;at:Date;name:string})[]>`
    SELECT v.id,v."occurredAt" AS at,n.name,a.host,v.ip,v."sourceBasis" AS basis,(v."peerIp"=v.ip AND v."proxyRouteId" IS NULL) IS TRUE AS direct
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    JOIN "AgentNode" n ON n.id=v."agentId" WHERE v.id=ANY(${[...links.keys()]}::text[]) AND v."agentId"=${agentId}
      AND n.status='active' AND n.mode='unified' AND NOT a."inventoryExcluded" AND ${businessVisit}`;
  for(const {id,at,name,host,ip,basis,direct} of visits){
    for(const [hash,target] of links.get(id)!){
      const exact=indicators.find(i=>i.kind==="urlsha"?i.value===hash:i.kind==="urlset"&&i.value===hash.slice(0,3)&&i.label.includes(hash));
      const hit=exact??indicators.find(i=>["ip","domain"].includes(i.kind)&&i.value===target);
      if(!hit)continue;
      const scope=exact?"完整链接":"仅关联主机";
      await record({agentId,asset:name,kind:"url",at,subject:host+" · "+target+" · "+scope+" · "+(ip??"未知来源"),
        origin:ip?{host,ip,basis,direct}:undefined,details:[names[hit.feed],scope,"请求携带链接，未确认下载","访问记录 "+id]});
    }
  }
}
