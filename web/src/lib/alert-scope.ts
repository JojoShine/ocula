import type { Prisma } from "@prisma/client";
import { enabledMonitorKinds } from "./availability";
import prisma from "./prisma";
import { ACTIONABLE_FACT_WHERE } from "./fact-eligibility";

export const monitored: Prisma.HostAlertWhereInput = {
  OR:[{agent:{status:"active"}},{ssh:{paused:false}},{ssh:{lastError:{not:null}}}],
};
export const liveService = {monitor:{paused:false,kind:{in:enabledMonitorKinds}}};
export const active = {OR:[monitored,liveService],resolvedAt:null};

// A shared resource may already be represented in several business incidents.
export async function unlinkedAlerts() {
  const signals = await prisma.incidentSignal.findMany({
    where:{endedAt:null,kind:{in:["host","service","risk","external","gateway"]},incident:{stage:{not:"closed"}}},
    select:{kind:true,sourceId:true,reopenCount:true},distinct:["kind","sourceId","reopenCount"],
  });
  const cycles=new Map<number,string[]>();
  for(const s of signals)if(s.kind==="risk"){
    const cycle=s.reopenCount??0;
    if(!cycles.has(cycle))cycles.set(cycle,[]);
    cycles.get(cycle)!.push(s.sourceId);
  }
  return {
    external:new Set(signals.filter(s=>(s.kind==="external"||s.kind==="gateway")).map(s=>s.sourceId)),
    hosts:{...active,id:{notIn:signals.filter(s=>s.kind==="host"||s.kind==="service").map(s=>s.sourceId)}},
    facts:{AND:[ACTIONABLE_FACT_WHERE,...Array.from(cycles,([reopenCount,ids])=>({NOT:{reopenCount,id:{in:ids}}}))]},
  };
}
