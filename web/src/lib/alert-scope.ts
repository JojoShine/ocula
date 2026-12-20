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
    where:{endedAt:null,kind:{in:["host","service","risk"]},incident:{stage:{not:"closed"}}},
    select:{kind:true,sourceId:true},distinct:["kind","sourceId"],
  });
  return {
    hosts:{...active,id:{notIn:signals.filter(s=>s.kind!=="risk").map(s=>s.sourceId)}},
    facts:{...ACTIONABLE_FACT_WHERE,id:{notIn:signals.filter(s=>s.kind==="risk").map(s=>s.sourceId)}},
  };
}
