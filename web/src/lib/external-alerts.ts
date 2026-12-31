import {webSource} from "./review-sources";
import {createHash} from "node:crypto";
import {isIP} from "node:net";
import type {ExternalAlert,Prisma} from "@prisma/client";
import {z} from "zod";
import {parseAssetAuthority} from "./asset-host";
import {normalizePath} from "./detector";
import {probeRule,type Provider} from "./alert-providers";
import {address} from "./ip-guard";

export class AlertError extends Error {
  constructor(message:string,readonly status=400){super(message);}
}
export const digest=(v:string)=>createHash("sha256").update(v).digest("hex");
export const externalRuleCode=(a:{provider:string;ruleKey:string})=>
  "EXT_FEED_"+a.provider.toUpperCase()+"_"+digest(a.ruleKey).slice(0,24).toUpperCase();
const scalar=z.union([z.string().max(256),z.number().finite()]).transform(String);
const code=scalar.pipe(z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,95}$/))
  .refine(s=>!s.includes("://")&&!/[a-zA-Z0-9]{40,}/.test(s));
const opt=scalar.nullish();
const uri=z.string().max(8192).nullish();
const crowd=z.object({id:opt,uuid:opt,scenario:code,batchPaths:z.unknown(),start_at:opt,created_at:opt,
  events:z.array(z.object({timestamp:opt,meta:z.array(z.object({key:z.string(),value:z.string()})).nullish()})).nullish()});
const crs=z.object({transaction:z.object({unique_id:opt,time_stamp:opt,host_ip:opt,host_port:opt,
  request:z.object({method:opt,uri,headers:z.record(z.unknown()).optional()}).optional(),
  response:z.object({http_code:opt}).optional(),
  messages:z.array(z.object({details:z.object({ruleId:opt,severity:opt,variable:z.unknown(),match:z.unknown()}).optional()}))})});
const zap=z.object({"@generated":opt,site:z.array(z.object({"@host":opt,"@port":opt,
  alerts:z.array(z.object({pluginid:code,riskcode:opt,instances:z.array(z.object({uri,method:opt,param:opt})).optional()}))}))});
const eve=z.object({event_type:z.literal("alert"),timestamp:z.string(),flow_id:opt,dest_ip:opt,dest_port:opt,
  alert:z.object({signature_id:code,severity:opt,category:z.unknown()}),
  http:z.object({hostname:opt,url:uri,http_method:opt,status:opt}).optional()});
const sigma=z.object({rule_id:code,event_id:opt,batchHits:z.unknown(),timestamp:z.string(),host:opt,level:opt,method:opt,path:uri,port:opt,status:opt});
const levels=["info","low","medium","high","critical"];

function time(value?:string|null){
  if(!value)return null;
  const t=Date.parse(value);
  return Number.isFinite(t)&&t>=0&&t<=Date.now()+300000?new Date(t):null;
}
// Accept only known labels. A matched value or an arbitrary log message must never reach the database.
const fieldNames=new Set("page pageNo pageSize pageIndex size count total status type sort order name title text keyword search content description message comment category id code action value query path url file filename lang language city region address district area state mode unit platform sortBy sortField orderBy orderType direction sortOrder menuName productName categoryName label displayText operationName".split(" "));
function position(value:unknown){
  if(typeof value!=="string" || value.length>256)return;
  const [kind,...parts]=value.split(":");
  const location=new Map([["ARGS","请求参数"],["ARGS_NAMES","参数名"],["REQUEST_COOKIES","请求 Cookie"],
    ["REQUEST_COOKIES_NAMES","Cookie 名"],["REQUEST_HEADERS","请求头"],["REQUEST_URI","请求路径"],
    ["REQUEST_FILENAME","请求路径"],["REQUEST_BODY","请求体"],["RESPONSE_BODY","响应体"],["XML","XML 节点"]]).get(kind);
  if(!location)return;
  const field=parts.join(":").split(".").pop()??"";
  return location+(/^ARGS(?:_NAMES)?$/.test(kind)&&fieldNames.has(field)?" · "+field:"");
}
function crsPosition(variable:unknown,match:unknown){
  const direct=position(variable);
  if(direct)return direct;
  if(typeof match!=="string" || match.length>8192)return;
  return position(/found within ([A-Z_]+(?::[a-zA-Z0-9_.-]+)?): /.exec(match)?.[1])??
    position(/against variable [`'"]([A-Z_]+(?::[a-zA-Z0-9_.-]+)?)[`'"]/i.exec(match)?.[1]);
}
function count(value:unknown){
  return typeof value==="number"&&Number.isInteger(value)&&value>0&&value<=5001?value:null;
}
const signatureClass=new Map([["Web Application Attack","疑似 Web 攻击"],["Attempted Information Leak","疑似信息探测"],
  ["A Network Trojan was detected","疑似木马通信"],["Potentially Bad Traffic","可疑网络流量"],
  ["Attempted Administrator Privilege Gain","疑似权限提升"],["Detection of a Network Scan","疑似网络扫描"]]);
type Input={rule:string;context?:string;ref?:string|null;at?:string|null;level?:string|null;target?:string|null;
  host?:string|null;port?:string|null;method?:string|null;status?:string|null};
function normalize(provider:Provider,item:Input){
  let target=item.target??"",authority=item.host,port=Number(item.port);
  if(/^https?:\/\//i.test(target)){
    if(!URL.canParse(target))throw new AlertError("告警地址无效");
    const url=new URL(target);
    target=url.pathname;authority=url.host;port=Number(url.port)||(url.protocol==="https:"?443:80);
  }
  const asset=parseAssetAuthority(authority??"");
  const host=asset?.host??null;
  const path=target.startsWith("/")?normalizePath(target):null;
  const method=item.method?.toUpperCase()??"";
  const observedAt=time(item.at);
  const status=Number(item.status);
  const row={provider,ruleKey:item.rule,matchContext:item.context??null,level:levels.includes(item.level??"")?item.level!:"unknown",
    host,port:asset?.port||(Number.isInteger(port)&&port>0&&port<=65535?port:null),
    method:/^(GET|POST|PUT|HEAD|OPTIONS|PATCH|DELETE|CONNECT|TRACE)$/.test(method)?method:null,
    path:path&&path.length<=1024?path:null,httpStatus:Number.isInteger(status)&&status>=100&&status<=599?status:null,observedAt};
  return {...row,id:digest(JSON.stringify([provider,item.rule,item.ref,item.at,host,row.port,row.method,path,row.httpStatus]))};
}

// A local hop never grants permission to trust forwarded headers. Scope both
// sides of each dedicated address mapping to its own collector.
export function probeRelayHops(){
  const hops=new Set<string>();
  const add=(agent:string,raw:string)=>{
    const ip=address(raw);
    if(agent&&ip)hops.add(agent+"@"+ip);
  };
  for(const value of [process.env.OCULA_LOCAL_HOPS,process.env.OCULA_TRUSTED_PROXY_HOPS]){
    for(const item of value?.split(",")??[]){
      const parts=item.trim().split("@");
      if(parts.length===2)add(parts[0],parts[1]);
    }
  }
  for(const item of process.env.OCULA_NODE_IP_MAP?.split(",")??[]){
    const parts=item.trim().split("=");
    if(parts.length!==3||!address(parts[1])||!address(parts[2]))continue;
    add(parts[0],parts[1]);
    add(parts[0],parts[2]);
  }
  return hops;
}

// The local adapter uses the first visit ID as the CrowdSec reference. Rebuild the
// alert ID to distinguish simultaneous requests without retaining a second IP copy.
type CrowdInput=Pick<ExternalAlert,"id"|"provider"|"ruleKey"|"observedAt"|"host"|"path"|"method"|"port"|"httpStatus">;
export async function crowdSources<T extends CrowdInput>(tx:Prisma.TransactionClient,rows:T[]){
  const sources=new Map<string,{sourceIp:string;sourceBasis:string;visitId:string;relay:boolean}>();
  const local=rows.filter((r):r is T & {host:string;observedAt:Date}=>
    r.provider==="crowdsec"&&!!r.host&&!!r.observedAt&&!r.path&&!r.method&&!r.port&&!r.httpStatus);
  if(!local.length)return sources;
  const hops=probeRelayHops();
  const visits=await tx.apiVisit.findMany({
    where:{httpStatus:{not:null},ip:{not:null},sourceBasis:{in:["peer","proxy"]},
      OR:local.map(r=>({occurredAt:r.observedAt,endpoint:{asset:{host:r.host,inventoryExcluded:false,status:{not:"ignored"}}}}))},
    select:{id:true,agentId:true,ip:true,sourceBasis:true,occurredAt:true,endpoint:{select:{asset:{select:{host:true}}}}},
  });

  for(const v of visits){
    if(!v.ip||!isIP(v.ip)||!parseAssetAuthority(v.ip))continue;
    const host=v.endpoint.asset.host;
    for(const row of local){
      if(row.host!==host||row.observedAt.getTime()!==v.occurredAt.getTime())continue;
      const {id}=normalize("crowdsec",{rule:row.ruleKey,ref:v.id,at:v.occurredAt.toISOString(),host});
      if(row.id===id)sources.set(id,{sourceIp:v.ip,sourceBasis:v.sourceBasis,visitId:v.id,
        relay:row.ruleKey===probeRule&&v.sourceBasis==="peer"&&hops.has(v.agentId+"@"+v.ip)});
    }
  }
  return sources;
}

export async function withCrowdSources<T extends ExternalAlert>(tx:Prisma.TransactionClient,rows:T[]){
  const sources=await crowdSources(tx,rows);
  return rows.map(({probeVisitId:_,...r})=>{
    const source=sources.get(r.id);
    return r.provider==="crowdsec"?{...r,sourceIp:source?.sourceIp??null,sourceBasis:source?.sourceBasis??null,relay:source?.relay,
      webSource:r.host&&source?webSource(r.host,source.sourceIp,source.sourceBasis):undefined}:r;
  });
}

function parseOne(provider:Provider,value:unknown):Input[]{
  switch(provider){
    case "crowdsec":{
      const a=crowd.parse(value),first=a.events?.[0];
      const meta=new Map(first?.meta?.map(m=>[m.key,m.value]));
      return [{rule:a.scenario,context:count(a.batchPaths)?"同批同来源访问 "+a.batchPaths+" 个不同路径":undefined,ref:a.uuid||a.id,at:a.start_at||a.created_at||first?.timestamp,
        host:meta.get("target_fqdn")||meta.get("target_ip")||meta.get("http_host"),
        method:meta.get("http_verb"),target:meta.get("http_path"),status:meta.get("http_status")}];
    }
    case "crs":{
      const t=crs.parse(value).transaction;
      const h=Object.entries(t.request?.headers??{}).find(([k])=>k.toLowerCase()==="host")?.[1];
      return t.messages.flatMap(({details:d})=>d?.ruleId&&/^9\d{5}$/.test(d.ruleId)&&!/^(949|959|980)/.test(d.ruleId)?[{
        rule:d.ruleId,context:crsPosition(d.variable,d.match),ref:t.unique_id,at:t.time_stamp,host:typeof h==="string"?h:t.host_ip,
        target:t.request?.uri,method:t.request?.method,port:t.host_port,status:t.response?.http_code,
        level:["critical","critical","critical","high","medium","low","info","info"][Number(d.severity??-1)]}]:[]);
    }
    case "zap":{
      const report=zap.parse(value);
      return report.site.flatMap(site=>site.alerts.flatMap(a=>(a.instances?.length?a.instances:[{}]).map(i=>({
        rule:a.pluginid,context:i.param?position("ARGS:"+i.param):undefined,at:report["@generated"],level:levels[Number(a.riskcode??-1)],
        ref:i.param,host:site["@host"],port:site["@port"],target:i.uri,method:i.method,
      }))));
    }
    case "suricata":{
      if(value && typeof value==="object" && "event_type" in value && typeof value.event_type==="string" && value.event_type!=="alert")return [];
      const a=eve.parse(value);
      return [{rule:a.alert.signature_id,context:typeof a.alert.category==="string"?signatureClass.get(a.alert.category):undefined,ref:a.flow_id,at:a.timestamp,host:a.http?.hostname||a.dest_ip,
        method:a.http?.http_method,target:a.http?.url,status:a.http?.status,port:a.dest_port,
        level:["unknown","high","medium","low","info"][Number(a.alert.severity??-1)]}];
    }
    case "sigma":{
      const a=sigma.parse(value);
      if(!time(a.timestamp))throw new AlertError("请使用有效的 Sigma 事件时间");
      return [{rule:a.rule_id,context:count(a.batchHits)?"该批次命中 "+a.batchHits+" 次请求":undefined,ref:a.event_id,at:a.timestamp,level:a.level?.toLowerCase(),host:a.host,
        target:a.path,method:a.method,port:a.port,status:a.status}];
    }
  }
}

export function parseAlerts(provider:Provider,text:string,refs?:Map<string,string>){
  let records:unknown[];
  const raw=text.trim();
  try{
    const doc:unknown=JSON.parse(raw);
    records=Array.isArray(doc)?doc:[doc];
  }catch{
    const lines=raw.split(/\r?\n/).filter(v=>v.trim());
    if(lines.length>2000)throw new AlertError("每批最多 2000 条输入记录");
    records=lines.map((line,i)=>{
      try{return JSON.parse(line) as unknown;}catch{throw new AlertError("JSON 格式无效，请检查第 "+(i+1)+" 行");}
    });
  }
  if(records.length>2000)throw new AlertError("每批最多 2000 条输入记录");
  let skipped=0;
  const rows:ReturnType<typeof normalize>[]=[];
  // The adapter sends one envelope per rule. Score only identified transactions within this batch.
  const groups=new Map<string,Map<string,typeof rows[number]>>();
  records.forEach((v,i)=>{
    try{
      const items=parseOne(provider,v);
      if(!items.length)skipped++;
      if(items.length+rows.length>500)throw new AlertError("每批最多 500 条告警，请分批提交");
      for(const item of items){
        const row=normalize(provider,item);
        if (provider==="crs" && item.ref && /^(93|94|95)/.test(item.rule)) {
          const side=item.rule.startsWith("95")?"响应":"请求";
          const key=JSON.stringify([item.ref,item.at,row.host,row.port,row.path,row.method,row.httpStatus,side]);
          const group=groups.get(key)??new Map<string,typeof row>();
          if (group.has(item.rule)) continue;
          group.set(item.rule,row);
          groups.set(key,group);
        }
        rows.push(row);
        if(refs && items.length===1 && (provider==="crs"||provider==="zap") &&
          v && typeof v==="object" && "_oculaRef" in v && typeof v._oculaRef==="string"){
          refs.set(row.id,v._oculaRef);
        }
      }
    }catch(e){
      if(e instanceof z.ZodError)throw new AlertError("第 "+(i+1)+" 条记录不符合所选来源格式");
      throw e;
    }
  });
  if(!records.length)throw new AlertError("没有输入记录");
  for (const group of groups.values()) {
    // Local reference score for visible rules only. The original engine score is unavailable.
    let score=0;
    for (const r of group.values()) score+=({critical:5,high:4,medium:3,low:2} as Record<string,number>)[r.level]??0;
    for (const r of group.values()) {
      const side=r.ruleKey.startsWith("95")?"响应":"请求";
      r.matchContext=[r.matchContext,`${side} ${group.size} 条规则 · 参考分 ${score}`].filter(Boolean).join(" · ");
    }
  }
  return {rows,skipped};
}

// Only store paths that are already in the managed inventory, never arbitrary URLs from a feed.
export async function keepKnownPaths(tx:Prisma.TransactionClient,rows:ReturnType<typeof normalize>[]){
  const paths=[...new Set(rows.flatMap(r=>r.path?[r.path]:[]))];
  const hosts=[...new Set(rows.flatMap(r=>r.host?[r.host]:[]))];
  const known=paths.length&&hosts.length?await tx.apiEndpoint.findMany({
    where:{asset:{host:{in:hosts},inventoryExcluded:false,status:{not:"ignored"}},normalizedPath:{in:paths}},
    select:{normalizedPath:true,asset:{select:{host:true}}},
  }):[];
  const allowed=new Set(known.map(a=>a.asset.host+" "+a.normalizedPath));
  for(const row of rows)if(!allowed.has(row.host+" "+row.path))row.path=null;
}
