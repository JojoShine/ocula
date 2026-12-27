import {createHmac,timingSafeEqual} from "node:crypto";
import {promisify} from "node:util";
import {gzip,gunzip} from "node:zlib";
import {z} from "zod";
import {unsealBoundCredential} from "./ssh-monitor";
import {normalize,type Feed,type Indicator} from "./intel-formats";

const compress=promisify(gzip),expand=promisify(gunzip);
type Config={version:string|null;sealed:string|null};
export function relayKey(row:Config){
  if(!row.sealed||!row.version)throw Error("relay config");
  return unsealBoundCredential("intel:relay:"+row.version,row.sealed);
}
function sign(key:string,context:string,bytes?:Uint8Array){
  const mac=createHmac("sha256",key).update(context);
  if(bytes)mac.update(bytes);
  return mac.digest("hex");
}
function matches(expected:string,actual:string|null){
  return !!actual&&/^[a-f0-9]{64}$/.test(actual)&&timingSafeEqual(Buffer.from(expected),Buffer.from(actual));
}
export function authorized(key:string,feed:Feed,stamp:string,proof:string|null){
  return /^\d{13}$/.test(stamp)&&Math.abs(Date.now()-Number(stamp))<=60000&&
    matches(sign(key,"pull:"+feed+":"+stamp),proof);
}
export async function packFeed(key:string,feed:Feed,stamp:string,payload:object){
  const bytes=await compress(JSON.stringify(payload),{level:1});
  return new Response(new Uint8Array(bytes),{headers:{
    "content-type":"application/octet-stream","cache-control":"private, no-store",
    "x-ocula-signature":sign(key,"feed:"+feed+":"+stamp,bytes),
  }});
}

const pack=z.object({
  version:z.string().regex(/^mirror-[a-f0-9]{20}$/),count:z.number().int().positive(),
  successAt:z.coerce.date(),items:z.array(z.object({
    kind:z.enum(["sha256","domain","ip","endpoint","urlsha","urlset"]),
    value:z.string(),label:z.string(),
  }).strict()).min(1).max(150000).optional(),
}).strict();
export function fresh(at:Date){
  const age=Date.now()-at.getTime();
  return age>=-60000&&age<3*3600000;
}

export async function pullFeed(feed:Feed,row:Config,current:string|null){
  const key=relayKey(row),stamp=String(Date.now());
  const url=new URL(row.version+"/api/v1/engines/intel/relay");
  if(url.protocol!=="https:")throw Error("HTTPS required");
  url.searchParams.set("feed",feed);
  const res=await fetch(url.href,{redirect:"error",cache:"no-store",signal:AbortSignal.timeout(feed==="urlhaus"?180000:45000),
    headers:{"x-ocula-time":stamp,"x-ocula-proof":sign(key,"pull:"+feed+":"+stamp),
      "x-ocula-version":current?.startsWith("mirror-")?current:""}});
  if(!res.ok||!res.body)throw Error("HTTP "+res.status);
  const reader=res.body.getReader(),chunks:Uint8Array[]=[];
  let size=0;
  while(true){
    const {done,value}=await reader.read();
    if(done)break;
    if((size+=value.length)>32*1024*1024){await reader.cancel();throw Error("limit")}
    chunks.push(value);
  }
  const bytes=Buffer.concat(chunks);
  if(!matches(sign(key,"feed:"+feed+":"+stamp,bytes),res.headers.get("x-ocula-signature")))throw Error("signature");
  const result=pack.parse(JSON.parse((await expand(bytes,{maxOutputLength:64*1024*1024})).toString("utf8")));
  if(!fresh(result.successAt)||(!result.items&&result.version!==current))throw Error("stale");
  const items:Indicator[]|undefined=result.items?.map(({kind,value,label})=>{
    if(kind==="urlset"){
      if(feed!=="urlhaus"||!/^[a-f0-9]{3}$/.test(value)||label.split("\n").some(v=>!v.startsWith(value)||!/^[a-f0-9]{64}$/.test(v)))throw Error("invalid bucket");
      return {kind,value,label};
    }
    if(feed==="bazaar"&&kind!=="sha256"||feed==="urlhaus"&&kind!=="domain"&&kind!=="ip")throw Error("invalid feed");
    return normalize(kind,value,label);
  });
  return {...result,items};
}
