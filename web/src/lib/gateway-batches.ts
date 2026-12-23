import type {Prisma} from "@prisma/client";
import {gatewayRule} from "./alert-providers";
import {digest} from "./external-alerts";
import {serverErrorPairs} from "./server-error-pairs";

const batchMs=300000;
const rule={provider:"sigma",ruleKey:gatewayRule,status:"pending",OR:[
  {matchContext:{startsWith:"该批次命中 "}},
  // Refresh masked batches summarized before chronological pairing.
  {matchContext:{startsWith:"5 分钟内网络采集 ",contains:"同组日志 "}},
]};

// Reconstruct one bounded worker window per tick. Never infer a filename from a masked log.
export async function reviewGatewayBatches(tx:Prisma.TransactionClient){
  const first=await tx.externalAlert.findFirst({where:{...rule,observedAt:{not:null}},
    select:{observedAt:true},orderBy:{receivedAt:"asc"}});
  if(!first?.observedAt)return;
  const start=new Date(Math.floor(+first.observedAt/batchMs)*batchMs);
  const end=new Date(+start+batchMs);
  const range={gte:start,lt:end};
  const alerts=await tx.externalAlert.findMany({where:{...rule,observedAt:range},take:100});
  const visits=await tx.apiVisit.findMany({where:{occurredAt:range,httpStatus:{in:[502,503,504]},
    endpoint:{asset:{inventoryExcluded:false,status:{not:"ignored"}}}},
    select:{id:true,occurredAt:true,httpStatus:true,observedBy:true,endpointId:true,endpoint:{
      select:{asset:{select:{host:true}},method:true,normalizedPath:true,observedPort:true}}},take:5001});
  const key=(host:string|null,port:number|null,method:string|null,path:string|null)=>JSON.stringify([host,port,method,path]);
  const groups=new Map<string,typeof visits>();
  for(const v of visits){
    const e=v.endpoint,k=key(e.asset.host,e.observedPort||null,e.method,e.normalizedPath);
    const group=groups.get(k)??[];
    group.push(v);
    groups.set(k,group);
  }
  const pairs=visits.length && visits.length<=5000?await serverErrorPairs(tx,start,end):new Map<string,string>();
  const byId=new Map(visits.map(v=>[v.id,v]));
  const reverse=new Map([...pairs].map(([log,wire])=>[wire,log]));
  const reported=new Set(alerts.map(row=>key(row.host,row.port,row.method,row.path)));
  for(const a of alerts){
    const rows=groups.get(key(a.host,a.port,a.method,a.path))??[];
    const count=/^(?:该批次命中 |5 分钟内网络采集 )(\d+) 次/.exec(a.matchContext??"")?.[1];
    const verified=visits.length<=5000 && rows.length===Number(count) &&
      rows.some(v=>+v.occurredAt===a.observedAt?.getTime() && v.httpStatus===a.httpStatus &&
        digest(JSON.stringify([a.provider,a.ruleKey,v.id,v.occurredAt.toISOString(),a.host,a.port,a.method,a.path,a.httpStatus]))===a.id);
    let context="来源摘要 · "+a.matchContext+"，无法完整核对本地批次";
    let archive=false;
    if(verified){
      const paired=rows.filter(v=>pairs.has(v.id)).length;
      const wire=rows.filter(v=>v.observedBy.includes("network")).length;
      const logs=rows.filter(v=>v.observedBy.some(s=>s.startsWith("log:"))).length;
      const remaining=rows.length-paired;
      const counts=[wire&&"网络采集 "+wire+" 次",logs&&"访问日志 "+logs+" 次"].filter(Boolean);
      context="5 分钟批次 · "+(counts.length?counts.join("、"):"采集 "+rows.length+" 次");
      if(paired)context+=" · 与网络配对 "+paired+" 次，去重后新增 "+remaining+" 次";
      const masked=new Set(rows.flatMap(v=>{
        const log=byId.get(reverse.get(v.id)??"");
        return log?.endpoint.normalizedPath.endsWith("/{redacted}")?[log.endpointId]:[];
      }));
      if(masked.size===1){
        const group=visits.filter(v=>masked.has(v.endpointId) && v.observedBy.some(s=>s.startsWith("log:")));
        const matched=group.filter(v=>pairs.has(v.id)).length;
        context+=" · 同组日志 "+group.length+" 次，其中 "+matched+" 次与网络配对，余下 "+(group.length-matched)+
          " 次无法归到具体文件。日志可能覆盖多个资源，请勿累加";
      }
      // Keep the alert when a counterpart falls outside the window or never triggered Sigma.
      archive=paired>0 && remaining<10 && rows.every(v=>{
        const wireId=pairs.get(v.id);
        if(!wireId)return true;
        const other=byId.get(wireId)?.endpoint;
        return other && reported.has(key(other.asset.host,other.observedPort||null,other.method,other.normalizedPath));
      });
      if(archive)context+=" · 去重后未达 10 次，已归档";
    }
    await tx.externalAlert.updateMany({where:{id:a.id,status:"pending"},data:{
      matchContext:context,...(archive&&{status:"archived"})}});
  }
}
