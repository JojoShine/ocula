import { recordHost } from "./host-history";
import prisma from "./prisma";
import { collect, MonitorError } from "./ssh-monitor";
import { deviceInput } from "./ssh-device";

const state = globalThis as typeof globalThis & { oculaDeviceTimer?: NodeJS.Timeout };
export const PERIOD = 60000;

async function tick() {
  const due = await prisma.sshDevice.findMany({
    where:{paused:false,nextPollAt:{lte:new Date()}}, orderBy:{nextPollAt:"asc"}, take:5,
  });
  await Promise.all(due.map(async row => {
    const nextPollAt = new Date(Date.now()+PERIOD);
    const claim = await prisma.sshDevice.updateMany({
      where:{id:row.id,paused:false,nextPollAt:row.nextPollAt}, data:{nextPollAt},
    });
    if (!claim.count) return;
    const where = {id:row.id,paused:false,nextPollAt};
    const {name, host, port, username, authType, fingerprint, iface, disk} = row;
    let data;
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
      data = e instanceof MonitorError ? { lastError:e.message, paused:e.pause } : {lastError:"设备配置异常。",paused:true};
    }
    const update = data;
    await prisma.$transaction(async tx => {
      const changed = await tx.sshDevice.updateMany({where,data:update});
      if (changed.count && "snapshot" in update) await recordHost(tx,{sshId:row.id},update.sampledAt,update.snapshot);
    });
  }));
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
  state.oculaDeviceTimer = setInterval(run,5000);
  state.oculaDeviceTimer.unref();
  void run();
}
