import type { Prisma } from "@prisma/client";
import { hostSnapshot, usage } from "./host-metrics";

export const defaults = {cpu:90, memory:90, disk:90};
export const resources = ["cpu", "memory", "disk"] as const;
export const labels = {cpu:"CPU", memory:"内存", disk:"根分区", stale:"采集中断"};
export type Resource = typeof resources[number];
export type Source = {agentId:string} | {sshId:string};
export type Limits = Record<Resource,number>;
export const staleMs = 120000;

export function readings(v: NonNullable<ReturnType<typeof hostSnapshot>>["values"]) {
  const used = v.memTotal !== undefined && v.memAvailable !== undefined ? v.memTotal - v.memAvailable : undefined;
  return {
    cpu:v.cpuPct, memory:usage(used,v.memTotal), disk:usage(v.rootUsed,v.rootTotal), load1:v.load1,
    rxBps:v.rxBps, txBps:v.txBps, readBps:v.readBps, writeBps:v.writeBps, tcp:v.tcp, retransPerSec:v.retransPerSec,
  };
}

export function transition<K extends Resource>(rows: ({at:Date} & Record<K,number|null>)[], metric:K, limit:number) {
  const consecutive = (n:number, high:boolean) => rows.length >= n && rows.slice(0,n).every((row,i) => {
    const value = row[metric];
    return value !== null && (value >= limit) === high && (!i || +rows[i-1].at - +row.at <= staleMs);
  });
  if (consecutive(3,true)) return "open";
  if (consecutive(2,false)) return "recover";
}

// Called while the source row is locked by its snapshot update.
export async function recordHost(tx:Prisma.TransactionClient, source:Source, at:Date, host:unknown) {
  const snapshot = hostSnapshot({host});
  if (!snapshot || !Object.values(snapshot.values).some(n=>n!==undefined)) return;
  const inserted = await tx.hostSample.createMany({data:[{...source,at,...readings(snapshot.values)}],skipDuplicates:true});
  if (!inserted.count) return;
  const rows = await tx.hostSample.findMany({where:source,orderBy:{at:"desc"},take:3});
  if (+rows[0].at !== +at) return;
  const limits = await tx.hostThreshold.findUnique({where:{id:1}}) ?? defaults;
  const active = await tx.hostAlert.findMany({where:{...source,resolvedAt:null}});
  const stale = active.find(a=>a.metric==="stale");
  if (stale) await tx.hostAlert.update({where:{id:stale.id},data:{resolvedAt:at}});
  for (const metric of resources) {
    const existing = active.find(a=>a.metric===metric);
    const threshold = limits[metric];
    const action = transition(rows,metric,threshold);
    const value = rows[0][metric];
    if (existing) {
      if (action==="recover") {
        await tx.hostAlert.update({where:{id:existing.id},data:{resolvedAt:at}});
      } else if (value !== null && value >= threshold) {
        await tx.hostAlert.update({where:{id:existing.id},data:{lastSeenAt:at,value,threshold}});
      }
    } else if (action==="open") {
      await tx.hostAlert.create({data:{...source,metric,threshold,value,openedAt:at,lastSeenAt:at}});
    }
  }
}

export type Point = {time:number; samples:number} & Record<keyof ReturnType<typeof readings>,number|null>;
export type History = {points:Point[]; step:number; end:number};
