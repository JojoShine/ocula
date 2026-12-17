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
  if (now >= cleanupAt) {
    await prisma.hostSample.deleteMany({where:{at:{lt:new Date(now-30*86400000)}}});
    cleanupAt = now+3600000;
  }
}

export function startHostMonitor() {
  if (state.oculaHostTimer) return;
  let running = false;
  const run = async () => {
    if (running) return;
    running = true;
    try { await checkHosts(); }
    catch { console.warn("[ocula] host monitoring unavailable"); }
    finally { running = false; }
  };
  state.oculaHostTimer = setInterval(run,30000);
  state.oculaHostTimer.unref();
  void run();
}
