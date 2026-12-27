import {createHash} from "node:crypto";
import {type Prisma} from "@prisma/client";
import prisma from "./prisma";
import {pullFeed} from "./intel-relay";
import {unsealBoundCredential} from "./ssh-monitor";
import {feeds,names,readUrlhaus,parseExport,parsePack,period,upstream,upstreamVersion,type Feed,type Source,type Indicator,type Upstream} from "./intel-formats";

const hour=3600000;
export const sources=Object.keys(names) as Source[];
export const isFeed=(id:Source):id is Feed=>feeds.some(k=>id===k);
export function keyFrom(sealed?:string|null){
  return process.env.OCULA_ABUSECH_KEY?.trim()||(sealed?unsealBoundCredential("intel:abuse.ch",sealed):"");
}
export async function running(){
  const rows=await prisma.engineInstallation.findMany({where:{snapshot:{path:["running"],equals:true}},select:{provider:true}});
  return new Set(rows.map(r=>r.provider));
}
export const engine=(id:Source)=>id in upstream&&id!=="yara";

async function response(url:string,init:RequestInit={},timeout=30000){
  const r=await fetch(url,{...init,cache:"no-store",redirect:"error",signal:init.signal??AbortSignal.timeout(timeout)});
  if(!r.ok||!r.body)throw Error("HTTP "+r.status);
  return r.body;
}
async function download(url:string,init:RequestInit={}){
  const reader=(await response(url,init)).getReader(),parts:Uint8Array[]=[];
  let size=0;
  while(true){
    const {done,value}=await reader.read();
    if(done)break;
    if((size+=value.length)>16*1024*1024){await reader.cancel();throw Error("limit")}
    parts.push(value);
  }
  return Buffer.concat(parts).toString("utf8");
}

async function fetchFeed(id:Feed,key:string,renew:()=>Promise<void>|void){
  if(!/^[\w-]{12,160}$/.test(key))throw Error("key");
  if(id==="urlhaus"){
    // Slow links can take more than an hour. Bound both idle time and total duration.
    const idle=new AbortController();
    const timer=setTimeout(()=>idle.abort(new DOMException("idle","TimeoutError")),120000);
    const signal=AbortSignal.any([idle.signal,AbortSignal.timeout(150*60000)]);
    try{
      const body=await response("https://urlhaus-api.abuse.ch/v2/files/exports/"+key+"/recent.csv",{signal});
      return await readUrlhaus(body,signal,()=>{timer.refresh();return renew()});
    }finally{clearTimeout(timer)}
  }
  if(id==="threatfox")return parseExport(id,await download("https://threatfox-api.abuse.ch/api/v1/",{
    method:"POST",headers:{"Auth-Key":key,"Content-Type":"application/json"},body:JSON.stringify({query:"get_iocs",days:1})}));
  return parseExport(id,await download("https://mb-api.abuse.ch/v2/files/exports/"+key+"/recent.csv"));
}

async function check(id:Upstream){
  const url=id==="suricata"?"https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz.md5":
    "https://api.github.com/repos/"+upstream[id];
  return upstreamVersion(id,await download(url));
}

async function indicatorCount(tx:Prisma.TransactionClient,feed:string,version:string){
  const [r]=await tx.$queryRaw<{n:number}[]>`SELECT sum(CASE WHEN kind='urlset' THEN (length(label)+1)/65 ELSE 1 END)::int n
    FROM "IntelIndicator" WHERE feed=${feed} AND version=${version}`;
  return r.n;
}

// Commit the replacement index and its pointer together. Keep one complete fallback.
async function install(tx:Prisma.TransactionClient,id:Feed,old:string|null,version:string,items:Indicator[],incremental:boolean,at:Date){
  await tx.intelIndicator.deleteMany({where:{feed:id,...(old?{version:{not:old}}:{})}});
  const batch=id==="urlhaus"?256:items.length;
  for(let i=0;i<items.length;i+=batch){
    const payload=JSON.stringify(items.slice(i,i+batch));
    await tx.$executeRaw`INSERT INTO "IntelIndicator"(feed,version,kind,value,label,seen)
      SELECT ${id},${version},kind,value,label,${at} FROM jsonb_to_recordset(${payload}::jsonb) i(kind text,value text,label text)
      ON CONFLICT DO NOTHING`;
  }
  if(old&&incremental&&id!=="urlhaus"){
    const cutoff=new Date(+at-(id==="bazaar"?180:30)*24*hour);
    await tx.$executeRaw`INSERT INTO "IntelIndicator"(feed,version,kind,value,label,seen)
      SELECT feed,${version},kind,value,label,seen FROM "IntelIndicator" WHERE feed=${id} AND version=${old} AND seen>${cutoff}
      ON CONFLICT DO NOTHING`;
  }
  return indicatorCount(tx,id,version);
}

export async function sync(id:Source,actor:string,input?:{text:string;sha256:string}|{rollback:true},scheduled=false){
  const at=new Date();
  let lease=new Date(+at+(id==="urlhaus"?300000:90000));
  if(engine(id)&&!(await running()).has(id))return "引擎已停用或未纳管";
  const prior=await prisma.intelSource.upsert({where:{id},create:{id},update:{}});
  if(!prior.enabled&&!input)return "已暂停";
  const locked=await prisma.intelSource.updateMany({where:{id,enabled:prior.enabled,version:prior.version,checkedAt:prior.checkedAt,
    OR:[{lease:null},{lease:{lt:at}}]},data:{lease}});
  if(!locked.count)return "已有任务执行中，请刷新";
  let message="校验失败，已保留原版本";
  try{
    let version:string,items:Indicator[]|undefined;
    const relay=!input&&isFeed(id)?await prisma.intelSource.findUnique({where:{id:"relay"}}):null;
    let mirrored:Awaited<ReturnType<typeof pullFeed>>|undefined;
    const rollback=input&&"rollback" in input;
    if(rollback){
      if(!isFeed(id)||!prior.prior)throw Error();
      version=prior.prior;
    }else if(input&&"text" in input){
      if(!isFeed(id)||createHash("sha256").update(input.text).digest("hex")!==input.sha256)throw Error();
      items=parsePack(id,input.text);
      version="离线 "+input.sha256.slice(0,16);
    }else if(isFeed(id)&&relay?.enabled&&relay.version!=="publish"){
      message="情报镜像下载或校验失败，已保留原版本";
      try{
        mirrored=await pullFeed(id,relay,prior.version);
      }catch(e){
        if(e instanceof Error&&e.message==="HTTP 503")message="镜像源未就绪或已过期，已保留原版本";
        if(e instanceof Error&&e.message==="HTTP 401")message="镜像认证失败，请核对凭据和系统时间";
        throw e;
      }
      version=mirrored.version;
      items=mirrored.items;
    }else if(isFeed(id)){
      message="请检查 abuse.ch 密钥和网络连接";
      const key=keyFrom((await prisma.intelSource.findUnique({where:{id:"auth"}}))?.sealed);
      try{
        items=await fetchFeed(id,key,()=>{
          if(+lease-Date.now()>180000)return;
          const next=new Date(Date.now()+300000);
          return prisma.intelSource.updateMany({where:{id,lease},data:{lease:next}}).then(r=>{
            if(!r.count)throw Error("lease");
            lease=next;
          });
        });
      }catch(e){
        if(e instanceof Error){
          if(e.name==="TimeoutError"||e.name==="AbortError")message="下载超时，已保留原版本";
          else if(e instanceof TypeError)message="网络连接失败或下载中断，已保留原版本";
          else if(/^HTTP \d{3}$/.test(e.message))message="下载失败 "+e.message+"，已保留原版本";
          else if(e.message==="limit"||e.message.startsWith("invalid ")||e.message==="unexpected count"||e instanceof SyntaxError)
            message="数据为空、超限或格式不兼容，已保留原版本";
        }
        throw e;
      }
      version=createHash("sha256").update(JSON.stringify(items)).digest("hex").slice(0,20);
    }else{
      message="上游版本检查失败，请检查网络或限流状态";
      version=await check(id);
    }
    message="写入失败，已保留原版本";
    const completed=new Date();
    await prisma.$transaction(async tx=>{
      const changed=version!==prior.version;
      let count=prior.count;
      if(changed&&isFeed(id)){
        count=rollback?await indicatorCount(tx,id,version):
          await install(tx,id,prior.version,version,items!,!input&&!mirrored&&!prior.version?.startsWith("离线 "),at);
        if(!count)throw Error();
      }
      if(mirrored&&count!==mirrored.count)throw Error("mirror count mismatch");
      const result=await tx.intelSource.updateMany({where:{id,lease},data:{version,count,lease:null,checkedAt:completed,successAt:mirrored?.successAt??completed,
        ...(changed?{prior:prior.version}:{}),...(rollback?{enabled:false}:{}),failures:0,error:null}});
      if(!result.count)throw Error();
      if(changed||!scheduled)await tx.auditLog.create({data:{actor,action:rollback?"intel.rollback":input?"intel.import":"intel.sync",
        targetType:"intel",targetId:id,detailJson:{version,count,...(mirrored?{mirror:relay?.version,sourceAt:mirrored.successAt.toISOString()}:{})}}});
    },{timeout:30000});
    return null;
  }catch{
    await prisma.intelSource.updateMany({where:{id,lease},data:input?{lease:null}:{lease:null,checkedAt:new Date(),error:message,failures:{increment:1}}});
    return message;
  }
}
export async function syncDue(now=Date.now()){
  const rows=await prisma.intelSource.findMany(),active=await running();
  const mirror=rows.find(r=>r.id==="relay"&&r.enabled&&r.version!=="publish");
  const auth=mirror||process.env.OCULA_ABUSECH_KEY||rows.find(r=>r.id==="auth")?.sealed;
  for(const id of sources){
    const s=rows.find(r=>r.id===id);
    if(s?.enabled===false||(isFeed(id)&&!auth)||(engine(id)&&!active.has(id)))continue;
    const hours=s?.failures?(mirror&&isFeed(id)?0.25:1):period(id);
    if(s?.lease&&+s.lease>now||s?.checkedAt&&now- +s.checkedAt<hours*hour)continue;
    const job=sync(id,"Ocula",undefined,true);
    if(id==="urlhaus")void job.catch(()=>console.warn("[ocula] URLhaus sync deferred"));
    else await job;
  }
}
