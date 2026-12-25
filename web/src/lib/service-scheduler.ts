import type { ServiceMonitor } from "@prisma/client";
import prisma from "./prisma";
import { enabledMonitorKinds, checkState, snmpRate, type CheckMetrics } from "./availability";
import { checkService } from "./service-check";

const state = globalThis as typeof globalThis & { oculaServiceTimer?:NodeJS.Timeout };
let cleanupAt = 0;
async function poll(row:ServiceMonitor) {
  const nextPollAt = new Date(Date.now()+60000);
  const claim = await prisma.serviceMonitor.updateMany({
    where:{id:row.id,paused:false,nextPollAt:row.nextPollAt},data:{nextPollAt},
  });
  if (!claim.count) return;
  const result = await checkService(row, { db: prisma });
  const monitorId = row.id;
  await prisma.$transaction(async tx=>{
    const lock = await tx.serviceMonitor.updateMany({where:{id:monitorId,paused:false,nextPollAt},data:{nextPollAt}});
    if (!lock.count) return;
    const previous = await tx.serviceCheck.findMany({where:{monitorId},orderBy:{at:"desc"},take:2});
    const current = result.metrics;
    if (row.ifIndex && previous.length) {
      const last = previous[0].metrics as CheckMetrics;
      const elapsed = (+result.at- +previous[0].at)/1000;
      if (current.uptime!==undefined && last.uptime!==undefined && current.uptime>=last.uptime && current.iface===last.iface) {
        current.rxBps = snmpRate(last.rx,current.rx,elapsed);
        current.txBps = snmpRate(last.tx,current.tx,elapsed);
      }
    }
    await tx.serviceCheck.create({data:{monitorId,...result}});
    const action = checkState([result,...previous]);
    const where = {monitorId,resolvedAt:null,metric:"availability"};
    if (action==="open") {
      const updated = await tx.hostAlert.updateMany({where,data:{lastSeenAt:result.at}});
      if (!updated.count) await tx.hostAlert.create({data:{...where,openedAt:result.at,lastSeenAt:result.at,threshold:3}});
    } else if (action==="recover") {
      await tx.hostAlert.updateMany({where,data:{resolvedAt:result.at}});
    }
    if (row.kind==="https" && current.daysLeft!==undefined) {
      const tlsWhere = {monitorId,resolvedAt:null,metric:"tls"};
      if (current.tlsWarn) {
        const updated = await tx.hostAlert.updateMany({where:tlsWhere,data:{lastSeenAt:result.at,value:current.daysLeft}});
        if (!updated.count) await tx.hostAlert.create({data:{...tlsWhere,openedAt:result.at,lastSeenAt:result.at,value:current.daysLeft,threshold:15}});
      } else {
        await tx.hostAlert.updateMany({where:tlsWhere,data:{resolvedAt:result.at}});
      }
    }
  });
}

async function tick() {
  const now = Date.now();
  const due = await prisma.serviceMonitor.findMany({where:{kind:{in:enabledMonitorKinds},paused:false,nextPollAt:{lte:new Date(now)}},orderBy:{nextPollAt:"asc"},take:6});
  const results = await Promise.allSettled(due.map(poll));
  if (results.some(r=>r.status==="rejected")) console.warn("[ocula] service sample unavailable");
  if (now>=cleanupAt) {
    await prisma.serviceCheck.deleteMany({where:{at:{lt:new Date(now-30*86400000)}}});
    cleanupAt = now+3600000;
  }
}

export function startServiceMonitor() {
  if (state.oculaServiceTimer) return;
  let running = false;
  const run = async () => {
    if (running) return;
    running=true;
    try { await tick(); }
    catch { console.warn("[ocula] service scheduling unavailable"); }
    finally { running=false; }
  };
  state.oculaServiceTimer = setInterval(run,5000);
  state.oculaServiceTimer.unref();
  void run();
}
