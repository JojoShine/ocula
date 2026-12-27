import type { SshDevice } from "@prisma/client";
import { describeDuration } from "./ssh-diagnostic";
import { recordHost } from "./host-history";
import prisma from "./prisma";
import { scheduleVersionReview } from "./review-precompute";
import { collect, MonitorError } from "./ssh-monitor";
import { deviceInput } from "./ssh-device";
import { auditHostSoftware } from "./host-software-audit";
import { parseSoftwareAudit } from "./host-advisories";

const state = globalThis as typeof globalThis & { oculaDeviceTimer?: NodeJS.Timeout };
export const PERIOD = 60000;
const AUDIT_PERIOD_MS = 24 * 3600 * 1000;
let lastAutoAuditCheck = 0;
let autoAuditBusy = false;

async function maybeAutoAuditOne() {
  const now = Date.now();
  if (autoAuditBusy || now - lastAutoAuditCheck < 120000) return;
  lastAutoAuditCheck = now;
  autoAuditBusy = true;
  try {
    const candidates = await prisma.sshDevice.findMany({
      where: { paused: false, lastError: null },
      orderBy: { sampledAt: "desc" },
      take: 80,
    });
    const stale = candidates.find(d => {
      const parsed = parseSoftwareAudit(d.softwareAudit);
      if (!parsed) return true;
      const t = Date.parse(parsed.auditedAt);
      return !Number.isFinite(t) || now - t > AUDIT_PERIOD_MS;
    });
    if (!stale) return;
    const device = deviceInput.parse({
      name: stale.name, host: stale.host, port: stale.port,
      username: stale.username, authType: stale.authType,
      fingerprint: stale.fingerprint, iface: stale.iface, disk: stale.disk,
    });
    const audit = await auditHostSoftware(device, stale.sealed);
    await prisma.sshDevice.update({ where: { id: stale.id }, data: { softwareAudit: audit } });
    scheduleVersionReview();
  } catch {
    // Low-frequency audit failures never interrupt 60s host monitoring
  } finally {
    autoAuditBusy = false;
  }
}

// Slow SSH authentication must not block every free sampling slot.
const active = new Set<string>();
async function tick() {
  if(active.size>=5) return;
  const due = await prisma.sshDevice.findMany({
    where:{paused:false,nextPollAt:{lte:new Date()},id:{notIn:[...active]}}, orderBy:{nextPollAt:"asc"}, take:5-active.size,
  });
  for(const row of due){
    active.add(row.id);
    void sample(row).catch(()=>console.warn("[ocula] device sampling unavailable")).finally(()=>active.delete(row.id));
  }
  void maybeAutoAuditOne();
}

async function sample(row:SshDevice){
    const nextPollAt = new Date(Date.now()+PERIOD);
    const claim = await prisma.sshDevice.updateMany({
      where:{id:row.id,paused:false,nextPollAt:row.nextPollAt}, data:{nextPollAt},
    });
    if (!claim.count) return;
    const where = {id:row.id,paused:false,nextPollAt};
    const {name, host, port, username, authType, fingerprint, iface, disk} = row;
    const started=Date.now();
    let data;
    let failure;
    try {
      const device = deviceInput.parse({name,host,port,username,authType,fingerprint,iface,disk});
      const previous = row.counters as Record<string,number>;
      const last = row.snapshot as {interface?:string};
      const result = await collect(device,row.sealed,previous);
      if (result.snapshot.interface !== last.interface) {
        delete result.snapshot.values.rxBps;
        delete result.snapshot.values.txBps;
      }
      data = result;
    } catch (e) {
      if (!row.lastError) failure = {
        stage:e instanceof MonitorError ? e.stage : "config",
        code:e instanceof MonitorError ? e.code : "invalid",
        durationMs:Date.now()-started,queueMs:Math.max(0,started-row.nextPollAt.getTime()),
      };
      data = e instanceof MonitorError ? { lastError:e.message+"（耗时 "+describeDuration(Date.now()-started)+"）", paused:e.pause } : {lastError:"设备配置异常。",paused:true};
    }
    const update = data;
    const diagnostic = failure;
    await prisma.$transaction(async tx => {
      const changed = await tx.sshDevice.updateMany({where,data:update});
      if (changed.count && diagnostic) await tx.auditLog.create({data:{
        actor:"system",action:"device.sample_failed",targetType:"sshDevice",targetId:row.id,detailJson:diagnostic,
      }});
      if (changed.count && "snapshot" in update) await recordHost(tx,{sshId:row.id},update.sampledAt,update.snapshot);
    });
}

export function startDeviceMonitor() {
  if (state.oculaDeviceTimer || !process.env.OCULA_DEVICE_KEY_FILE) return;
  let running = false;
  const run = async () => {
    if (running) return;
    running = true;
    try { await tick(); }
    catch { console.warn("[ocula] device scheduling unavailable"); }
    finally { running = false; }
  };
  // Refill free slots promptly even when several SSH handshakes take 10s.
  state.oculaDeviceTimer = setInterval(run,2000);
  state.oculaDeviceTimer.unref();
  void run();
}
