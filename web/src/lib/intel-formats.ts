import {createHash} from "node:crypto";
import {isIP} from "node:net";
import {z} from "zod";

export const feeds=["bazaar","threatfox","urlhaus"] as const;
export type Feed=typeof feeds[number];
export const upstream={
  crowdsec:"crowdsecurity/hub/commits?per_page=1",
  sigma:"SigmaHQ/sigma/releases/latest",
  crs:"coreruleset/coreruleset/releases/latest",
  zap:"zaproxy/zap-extensions/commits?path=addOns/pscanrules&per_page=1",
  suricata:"", // ET Open publishes a digest, not an engine release.
  yara:"YARAHQ/yara-forge/releases/latest",
};
export type Upstream=keyof typeof upstream;
export const names={bazaar:"MalwareBazaar",threatfox:"ThreatFox",urlhaus:"URLhaus",crowdsec:"CrowdSec Hub",sigma:"Sigma",crs:"OWASP CRS",zap:"ZAP 被动规则",suricata:"Suricata ET Open",yara:"YARA Forge"};
export type Source=keyof typeof names;
export const period=(id:Source)=>id==="crs"||id==="zap"?168:id in upstream?24:1;
export function upstreamVersion(id:Upstream,text:string){
  if(id==="suricata")return z.string().regex(/^[a-f0-9]{32,64}$/i).parse(text.trim().split(/\s/)[0]);
  const data=JSON.parse(text);
  const value=upstream[id].includes("/commits?")?data?.[0]?.sha:data?.tag_name;
  return z.string().regex(/^[\w.+-]{1,100}$/).parse(value);
}

const item=z.object({kind:z.enum(["sha256","ip","endpoint","domain","urlsha"]),value:z.string().max(254),label:z.string().max(100).optional()}).strict();
export function normalize(kind:z.infer<typeof item>["kind"],input:string,label:string){
  const value=input.trim().toLowerCase().replace(/\.$/,"");
  const colon=value.lastIndexOf(":"),port=value.slice(colon+1);
  const valid=kind==="sha256"||kind==="urlsha"?/^[a-f0-9]{64}$/.test(value):
    kind==="ip"?!!isIP(value):kind==="endpoint"?isIP(value.slice(0,colon))===4&&/^[1-9]\d{0,4}$/.test(port)&&+port<=65535:
    !isIP(value)&&value.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value);
  if(!valid)throw Error("invalid indicator");
  return {kind,value,label:label.replace(/[\x00-\x1f]/g," ").trim().slice(0,100)||"未分类"};
}
export type Indicator=ReturnType<typeof normalize>|{kind:"urlset";value:string;label:string};
export function urlIndicators(url:string,allowWebSocket=false){
  const u=new URL(url);
  const socket=allowWebSocket&&(u.protocol==="ws:"||u.protocol==="wss:");
  if(!socket&&u.protocol!=="http:"&&u.protocol!=="https:")throw Error("invalid URL");
  const name=u.hostname.replace(/^\[|\]$/g,"");
  u.hash="";
  return [normalize(isIP(name)?"ip":"domain",name,socket?"可疑 WebSocket 关联主机":"恶意下载地址关联主机"),
    normalize("urlsha",createHash("sha256").update(u.href).digest("hex"),socket?"可疑 WebSocket 链接":"恶意下载链接")];
}

export function parsePack(feed:Feed,raw:string){
  const {indicators}=z.object({source:z.literal(feed),indicators:z.array(item).min(1).max(25000)}).strict().parse(JSON.parse(raw));
  return indicators.map(i=>{
    if(feed==="bazaar"&&i.kind!=="sha256"||feed==="urlhaus"&&!["ip","domain","urlsha"].includes(i.kind))throw Error("wrong indicator type");
    return normalize(i.kind,i.value,i.label??"");
  });
}

// Both official CSV feeds quote fields, including URLs containing commas.
function csv(line:string){
  const fields:string[]=[];
  let quoted=false,field="";
  for(let i=0;i<line.length;i++){
    const ch=line[i];
    if(ch==='"'){
      if(quoted&&line[i+1]==='"'){field+=ch;i++}else quoted=!quoted;
    }else if(!quoted&&ch===","){fields.push(field.trim());field=""}
    else field+=ch;
  }
  if(quoted)throw Error("incomplete CSV");
  return [...fields,field.trim()];
}
function urlhausLine(fields:string[]){
  if(fields[3]==="online")return urlIndicators(fields[2]);
  if(!["offline","unknown"].includes(fields[3]))throw Error("invalid row");
}

// URLhaus recent.csv expands to tens of MiB. Group exact digests by prefix to avoid 250k index rewrites per refresh.
export async function readUrlhaus(stream:ReadableStream<Uint8Array>,signal?:AbortSignal,onProgress?:()=>Promise<void>|void){
  const rows=new Map<string,Indicator>();
  const buckets=new Map<string,Set<string>>();
  const reader=stream.getReader(),decoder=new TextDecoder("utf8",{fatal:true});
  const cancel=()=>{void reader.cancel().catch(()=>{})};
  signal?.addEventListener("abort",cancel,{once:true});
  let pending="",size=0;
  try{
    while(true){
      signal?.throwIfAborted();
      const {done,value}=await reader.read();
      signal?.throwIfAborted();
      const renewal=onProgress?.();
      if(renewal)await renewal;
      size+=value?.length??0;
      if(size>128*1024*1024)throw Error("limit");
      const lines=(pending+decoder.decode(value,{stream:!done})).split("\n");
      pending=done?"":lines.pop()!;
      if(pending.length>16384)throw Error("line too long");
      for(const raw of lines){
        const line=raw.trim();
        if(!line||line.startsWith("#"))continue;
        if(line.length>16384)throw Error("line too long");
        const i=urlhausLine(csv(line));
        if(!i)continue;
        rows.set(i[0].value,i[0]);
        const hash=i[1].value,prefix=hash.slice(0,3);
        const bucket=buckets.get(prefix)??new Set<string>();
        bucket.add(hash);
        buckets.set(prefix,bucket);
        if(rows.size>100000)throw Error("unexpected count");
      }
      if(done)break;
    }
  }finally{
    signal?.removeEventListener("abort",cancel);
    cancel();
  }
  if(!rows.size)throw Error("unexpected count");
  for(const [value,digests] of buckets)rows.set(value,{kind:"urlset",value,label:[...digests].join("\n")});
  return [...rows.values()];
}

export function parseExport(feed:Exclude<Feed,"urlhaus">,text:string){
  const rows=new Map<string,Indicator>();
  function add(i:Indicator){rows.set(i.kind+":"+i.value,i)}
  if(feed==="threatfox"){
    const r=JSON.parse(text);
    if(r.query_status!=="ok"||!Array.isArray(r.data))throw Error("invalid response");
    for(const x of r.data){
      if(!(Number(x.confidence_level)>=75))continue;
      const type=x.ioc_type,label=String(x.malware_printable??x.malware??"");
      if(type==="ip:port"&&isIP(String(x.ioc).split(":")[0])===4)add(normalize("endpoint",x.ioc,label));
      if(type==="domain"||type==="sha256_hash")add(normalize(type==="domain"?"domain":"sha256",x.ioc,label));
      if(type==="url")urlIndicators(x.ioc,true).forEach(add);
    }
  }else{
    for(const raw of text.split(/\r?\n/)){
      const line=raw.trim();
      if(!line||line.startsWith("#"))continue;
      if(line.length>16384)throw Error("line too long");
      const f=csv(line);
      add(normalize("sha256",f[1],f[8]??""));
    }
  }
  if(!rows.size||rows.size>100000)throw Error("unexpected count");
  return [...rows.values()];
}
