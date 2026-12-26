import { runBaselines,replayBaselines } from "./baseline-engine";
import { analyzeObservations } from "./observation-analysis";
import prisma from "./prisma";
import { staleMs } from "./host-history";

const state = globalThis as typeof globalThis & { oculaHostTimer?: NodeJS.Timeout };
let cleanupAt = 0;

async function checkHosts() {
  const now = Date.now();
  const cutoff = new Date(now-staleMs);
  await prisma.$transaction(async tx => {
    // Lock only overdue sources. Recheck the timestamp before opening an alert.
    const agents = await tx.$queryRaw<{id:string}[]>`
      SELECT id FROM "AgentNode" a WHERE status='active' AND "statsJson" ? 'host'
      AND (mode <> 'unified' OR "collectionPolicy"->>'host' IS DISTINCT FROM 'false')
      AND ("statsJson"->>'hostReceivedAt')::bigint < ${+cutoff}
      AND NOT EXISTS (SELECT FROM "HostAlert" WHERE "agentId"=a.id AND metric='stale' AND "resolvedAt" IS NULL)
      FOR UPDATE SKIP LOCKED`;
    const devices = await tx.$queryRaw<{id:string}[]>`
      SELECT id FROM "SshDevice" d WHERE (NOT paused OR "lastError" IS NOT NULL) AND "sampledAt" < ${cutoff}
      AND NOT EXISTS (SELECT FROM "HostAlert" WHERE "sshId"=d.id AND metric='stale' AND "resolvedAt" IS NULL)
      FOR UPDATE SKIP LOCKED`;
    const sources = [...agents.map(a=>({agentId:a.id})),...devices.map(d=>({sshId:d.id}))];
    if (sources.length) await tx.hostAlert.createMany({skipDuplicates:true,data:sources.map(source=>({
      ...source,metric:"stale",threshold:staleMs/1000,openedAt:new Date(now),lastSeenAt:new Date(now),
    }))});
  });
  await prisma.hostLogEvidence.deleteMany({where:{expiresAt:{lte:new Date(now)}}});
  if (now >= cleanupAt) {
    await prisma.egressSample.deleteMany({where:{at:{lt:new Date(now-7*86400000)}}});
    await prisma.egressAllow.deleteMany({where:{until:{lt:new Date(now)}}});
    const retained=await prisma.incidentSignal.findMany({where:{kind:"observation",incident:{stage:{not:"closed"}}},select:{sourceId:true}});
    const id={notIn:retained.map(r=>r.sourceId)};
    await prisma.observationRisk.deleteMany({where:{id,kind:"egress",lastAt:{lt:new Date(now-7*86400000)}}});
    await prisma.observationRisk.deleteMany({where:{id,kind:"reading",lastAt:{lt:new Date(now-30*86400000)}}});
    await prisma.flowWindow.deleteMany({where:{at:{lt:new Date(now-7*86400000)}}});
    await prisma.hostSample.deleteMany({where:{at:{lt:new Date(now-30*86400000)}}});
    cleanupAt = now+3600000;
  }
}

export function startHostMonitor() {
  if (state.oculaHostTimer) return;
  let running = false,nextAnalysis=0;
  const run = async () => {
    if (running) return;
    running = true;
    try {
      await checkHosts();
      if(Date.now()>=nextAnalysis){
        nextAnalysis=Date.now()+60000;
        try {
          await analyzeObservations();
        } catch(e) {
          console.warn("[ocula] observation analysis unavailable",e instanceof Error?e.name:"unknown");
          return;
        }
        // A failed window must not starve corrections for previously committed windows.
        for(const [task,runTask] of [["baseline",runBaselines],["baseline replay",replayBaselines]] as const){
          try {
            await runTask();
          } catch(e) {
            console.warn("[ocula] "+task+" unavailable",e instanceof Error?e.name:"unknown");
          }
        }
      }
    }
    catch { console.warn("[ocula] host monitoring unavailable"); }
    finally { running = false; }
  };
  state.oculaHostTimer = setInterval(run,30000);
  state.oculaHostTimer.unref();
  void run();
}
