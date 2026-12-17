import {createHash} from "node:crypto";
import type {Prisma} from "@prisma/client";
import {z} from "zod";
import {parseAssetAuthority} from "./asset-host";
import {normalizePath} from "./detector";
import type {Provider} from "./alert-providers";

export class AlertError extends Error {
  constructor(message:string,readonly status=400){super(message);}
}
export const digest=(v:string)=>createHash("sha256").update(v).digest("hex");
const scalar=z.union([z.string().max(256),z.number().finite()]).transform(String);
const code=scalar.pipe(z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,95}$/))
  .refine(s=>!s.includes("://")&&!/[a-zA-Z0-9]{40,}/.test(s));
const opt=scalar.nullish();
const uri=z.string().max(8192).nullish();
const crowd=z.object({id:opt,uuid:opt,scenario:code,start_at:opt,created_at:opt,
  events:z.array(z.object({timestamp:opt,meta:z.array(z.object({key:z.string(),value:z.string()})).nullish()})).nullish()});
const crs=z.object({transaction:z.object({unique_id:opt,time_stamp:opt,host_ip:opt,host_port:opt,
  request:z.object({method:opt,uri,headers:z.record(z.unknown()).optional()}).optional(),
  response:z.object({http_code:opt}).optional(),
  messages:z.array(z.object({details:z.object({ruleId:opt,severity:opt}).optional()}))})});
const zap=z.object({"@generated":opt,site:z.array(z.object({"@host":opt,"@port":opt,
  alerts:z.array(z.object({pluginid:code,riskcode:opt,instances:z.array(z.object({uri,method:opt,param:opt})).optional()}))}))});
const eve=z.object({event_type:z.literal("alert"),timestamp:z.string(),flow_id:opt,dest_ip:opt,dest_port:opt,
  alert:z.object({signature_id:code,severity:opt}),
  http:z.object({hostname:opt,url:uri,http_method:opt,status:opt}).optional()});
const sigma=z.object({rule_id:code,event_id:opt,timestamp:z.string(),host:opt,level:opt,method:opt,path:uri,port:opt,status:opt});
const levels=["info","low","medium","high","critical"];

function time(value?:string|null){
  if(!value)return null;
  const t=Date.parse(value);
  return Number.isFinite(t)&&t>=0&&t<=Date.now()+300000?new Date(t):null;
}
type Input={rule:string;ref?:string|null;at?:string|null;level?:string|null;target?:string|null;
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
  const row={provider,ruleKey:item.rule,level:levels.includes(item.level??"")?item.level!:"unknown",
    host,port:asset?.port||(Number.isInteger(port)&&port>0&&port<=65535?port:null),
    method:/^(GET|POST|PUT|HEAD|OPTIONS|PATCH|DELETE|CONNECT|TRACE)$/.test(method)?method:null,
    path:path&&path.length<=1024?path:null,httpStatus:Number.isInteger(status)&&status>=100&&status<=599?status:null,observedAt};
  return {...row,id:digest(JSON.stringify([provider,item.rule,item.ref,item.at,host,row.port,row.method,path,row.httpStatus]))};
}

function parseOne(provider:Provider,value:unknown):Input[]{
  switch(provider){
    case "crowdsec":{
      const a=crowd.parse(value),first=a.events?.[0];
      const meta=new Map(first?.meta?.map(m=>[m.key,m.value]));
      return [{rule:a.scenario,ref:a.uuid||a.id,at:a.start_at||a.created_at||first?.timestamp,
        host:meta.get("target_fqdn")||meta.get("target_ip")||meta.get("http_host"),
        method:meta.get("http_verb"),target:meta.get("http_path"),status:meta.get("http_status")}];
    }
    case "crs":{
      const t=crs.parse(value).transaction;
      const h=Object.entries(t.request?.headers??{}).find(([k])=>k.toLowerCase()==="host")?.[1];
      return t.messages.flatMap(({details:d})=>d?.ruleId&&/^9\d{5}$/.test(d.ruleId)?[{
        rule:d.ruleId,ref:t.unique_id,at:t.time_stamp,host:typeof h==="string"?h:t.host_ip,
        target:t.request?.uri,method:t.request?.method,port:t.host_port,status:t.response?.http_code,
        level:["critical","critical","critical","high","medium","low","info","info"][Number(d.severity??-1)]}]:[]);
    }
    case "zap":{
      const report=zap.parse(value);
      return report.site.flatMap(site=>site.alerts.flatMap(a=>(a.instances?.length?a.instances:[{}]).map(i=>({
        rule:a.pluginid,at:report["@generated"],level:levels[Number(a.riskcode??-1)],
        ref:i.param,host:site["@host"],port:site["@port"],target:i.uri,method:i.method,
      }))));
    }
    case "suricata":{
      if(value && typeof value==="object" && "event_type" in value && typeof value.event_type==="string" && value.event_type!=="alert")return [];
      const a=eve.parse(value);
      return [{rule:a.alert.signature_id,ref:a.flow_id,at:a.timestamp,host:a.http?.hostname||a.dest_ip,
        method:a.http?.http_method,target:a.http?.url,status:a.http?.status,port:a.dest_port,
        level:["unknown","high","medium","low","info"][Number(a.alert.severity??-1)]}];
    }
    case "sigma":{
      const a=sigma.parse(value);
      if(!time(a.timestamp))throw new AlertError("请使用有效的 Sigma 事件时间");
      return [{rule:a.rule_id,ref:a.event_id,at:a.timestamp,level:a.level?.toLowerCase(),host:a.host,
        target:a.path,method:a.method,port:a.port,status:a.status}];
    }
  }
}

export function parseAlerts(provider:Provider,text:string){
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
  records.forEach((v,i)=>{
    try{
      const items=parseOne(provider,v);
      if(!items.length)skipped++;
      if(items.length+rows.length>500)throw new AlertError("每批最多 500 条告警，请分批提交");
      for(const item of items)rows.push(normalize(provider,item));
    }catch(e){
      if(e instanceof z.ZodError)throw new AlertError("第 "+(i+1)+" 条记录不符合所选来源格式");
      throw e;
    }
  });
  if(!records.length)throw new AlertError("没有输入记录");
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
