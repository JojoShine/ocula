import { z } from "zod";
import { hostMount } from "./host-metrics";

const device = z.string().max(63).regex(/^([a-zA-Z0-9_][a-zA-Z0-9_.-]*)?$/).default("");
export const address = z.object({
  host: z.string().min(1).max(253).regex(/^[a-zA-Z0-9:][a-zA-Z0-9.:-]*$/),
  port: z.number().int().min(1).max(65535),
}).strict();
export const deviceInput = address.extend({
  name: z.string().trim().min(1).max(100),
  username: z.string().regex(/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/),
  authType: z.enum(["password", "privateKey"]),
  fingerprint: z.string().regex(/^SHA256:[a-zA-Z0-9+/]{43}$/),
  iface: device, disk: device,
});
export type DeviceInput = z.infer<typeof deviceInput>;
export type DeviceRow = DeviceInput & {
  id: string; paused: boolean; lastError: string | null; sampledAt: string; fresh: boolean;
  snapshot: { interface: string; disk: string; values: Record<string, number>; mounts?: z.infer<typeof hostMount>[] };
};
export type Devices = { devices: DeviceRow[]; publicKey: string | null };

export function binding(d: DeviceInput) {
  return JSON.stringify([d.host, d.port, d.username, d.authType, d.fingerprint]);
}

// No configuration values are interpolated into this command.
export const READ_METRICS = [
  "export LC_ALL=C",
  `awk '/^cpu /{print $1,$2,$3,$4,$5,$6,$7,$8,$9} /^cpu[0-9]/{n++} /^btime /{print "boot",$2} END{print "cores",n}' /proc/stat`,
  `awk '{print "up",$1}' /proc/uptime`,
  `awk '{print "load",$1,$2,$3}' /proc/loadavg`,
  `awk '/^MemTotal:/{print "mem",$2} /^MemAvailable:/{print "avail",$2}' /proc/meminfo`,
  `df -B1 -P / | awk 'NR==2{print "root",$2,$3,$4}'`,
  `df -l -B1 -P -t ext2 -t ext3 -t ext4 -t xfs -t btrfs -t vfat -t exfat -t f2fs -t ntfs3 | awk '
    index($1,"/dev/")==1 && !index($1,"/dev/loop") && $6!="/" && !seen[$1]++ {
      size=$2; for(i=1;i<=5;i++) sub(/^[^[:space:]]+[[:space:]]+/,"")
      if(length($0)<=256){print "mount",size,$0; if(++n>=32) exit}
    }'`,
  `awk '/^Tcp:/{if(!n++){for(i=2;i<=NF;i++)a[$i]=i}else if(a["CurrEstab"]&&a["RetransSegs"])print "tcp",$a["CurrEstab"],$a["RetransSegs"]}' /proc/net/snmp`,
  `awk '$2=="00000000"{print "default",$1;exit}' /proc/net/route`,
  `awk 'NR>2{sub(/:$/,"",$1); print "net",$1,$2,$10}' /proc/net/dev`,
  `awk '$3!~/^(loop|ram)/{print "disk",$3,$6,$10}' /proc/diskstats`,
].join("; ");

type Numbers = Record<string, number>;
export function parseSample(text: string, config: Pick<DeviceInput, "iface" | "disk">, previous?: Numbers) {
  const lines = text.trim().split("\n").map(l => l.startsWith("mount ") ? l.split(" ") : l.trim().split(/\s+/));
  const iface = config.iface || lines.find(l => l[0] === "default" && /^[\w.-]{1,63}$/.test(l[1]))?.[1] || "";
  const disk = config.disk;
  const values: Numbers = {}, counters: Numbers = {};
  const mounts: z.infer<typeof hostMount>[] = [];
  for (const [key,...fields] of lines) {
    if (key === "mount") {
      const mount = hostMount.safeParse({total:Number(fields[0]),path:fields.slice(1).join(" ")});
      if (mount.success && mounts.length < 32 && !mounts.some(m=>m.path===mount.data.path)) mounts.push(mount.data);
      continue;
    }
    if (key === "net" || key === "disk") {
      if (fields.shift() !== (key === "net" ? iface : disk)) continue;
    }
    const nums = fields.map(Number);
    if (!nums.length || !nums.every(n => Number.isFinite(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER)) continue;
    const [a,b,c,d,e,f,g,h] = nums;
    switch (key) {
      case "cpu": if (nums.length === 8) { counters.busy = a+b+c+f+g+h; counters.idle = d+e; } break;
      case "cores": values.cores = a; break;
      case "boot": counters.boot = a; break;
      case "up": counters.up = a; break;
      case "mem": values.memTotal = a*1024; break;
      case "avail": values.memAvailable = a*1024; break;
      case "load": if (nums.length === 3) [values.load1, values.load5, values.load15] = nums; break;
      case "root": if (nums.length === 3) [values.rootTotal, values.rootUsed, values.rootAvailable] = nums; break;
      case "tcp": if (nums.length === 2) { values.tcp = a; counters.retransPerSec = b; } break;
      case "net": if (nums.length === 2) { counters.rxBps = a; counters.txBps = b; } break;
      case "disk": if (nums.length === 2) { counters.readBps = a*512; counters.writeBps = b*512; } break;
    }
  }
  if (!values.cores || !values.memTotal || !counters.boot || !counters.up || counters.busy === undefined) {
    throw new Error("invalid Linux metrics");
  }
  if (previous && previous.boot === counters.boot) {
    const seconds = counters.up - previous.up;
    if (seconds >= 1 && seconds <= 150) {
      values.intervalSec = seconds;
      const delta = (k: string) => counters[k] - previous[k];
      const busy = delta("busy"), idle = delta("idle");
      if (busy >= 0 && idle >= 0 && busy + idle > 0) values.cpuPct = busy / (busy + idle) * 100;
      for (const k of ["rxBps","txBps","readBps","writeBps","retransPerSec"]) {
        if (delta(k) >= 0) values[k] = delta(k) / seconds;
      }
    }
  }
  return { host: { interface: iface, disk, values, ...(mounts.length ? {mounts} : {}) }, counters };
}
