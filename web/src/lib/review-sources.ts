import type {Prisma} from "@prisma/client";
import {address,localEntry,protectedIP} from "./ip-guard";
import type {Review,WebSource} from "./review";

export function webSource(host:string,raw:string|null,basis:string,direct=false):WebSource|undefined{
  const ip=raw&&address(raw);
  if(!ip)return;
  const mode=!basis.split(",").every(b=>b==="peer"||b==="proxy")?"unverified":
    localEntry(ip)||protectedIP(ip)||address(host)===ip?"protected":basis==="peer"&&direct?"both":"nginx";
  return {host,ip,mode};
}

export function addSource(row:Review,source?:WebSource){
  if(!source)return;
  const sources=row.webSources??=[];
  const prev=sources.find(s=>s.ip===source.ip&&s.host===source.host);
  if(!prev)sources.push(source);
  else if(prev.mode==="unverified"||source.mode==="nginx"&&prev.mode==="both")prev.mode=source.mode;
  if(source.mode!=="unverified"&&source.mode!=="protected"&&!row.origins.includes(source.ip))row.origins.push(source.ip);
}

type Evidence={id:string;visitId:string|null;sourceIp:string|null};
export async function evidenceSources(tx:Prisma.TransactionClient,evidences:Evidence[]){
  const [visits,attacks]=await Promise.all([
    tx.apiVisit.findMany({where:{id:{in:evidences.flatMap(e=>e.visitId??[])}},
      select:{id:true,ip:true,sourceBasis:true,agentId:true,peerIp:true,proxyRouteId:true}}),
    tx.attackObservation.findMany({where:{evidenceId:{in:evidences.map(e=>e.id)}},
      select:{evidenceId:true,sourceIp:true,sourceBasis:true}}),
  ]);
  const byVisit=new Map(visits.map(v=>[v.id,v]));
  const byEvidence=new Map(attacks.map(o=>[o.evidenceId,o]));
  function source(host:string,e:Evidence){
    const v=e.visitId?byVisit.get(e.visitId):null,o=byEvidence.get(e.id);
    if(v?.ip)return webSource(host,v.ip,v.sourceBasis,v.peerIp===v.ip&&!v.proxyRouteId);
    if(o?.sourceIp)return webSource(host,o.sourceIp,o.sourceBasis);
    return webSource(host,e.sourceIp,"reported");
  }
  return {byVisit,source};
}
