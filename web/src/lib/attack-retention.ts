import { Prisma } from "@prisma/client";
import prisma from "./prisma";

// Expire identifying hop data separately from aggregate observations and encrypted evidence.
const state=globalThis as typeof globalThis & {attackExpiry?:NodeJS.Timeout};
export function startAttackExpiry() {
  if (state.attackExpiry) return;
  const expire=()=>prisma.attackObservation.updateMany({
    where:{occurredAt:{lt:new Date(Date.now()-30*86400000)},trace:{not:Prisma.DbNull}},
    data:{trace:Prisma.DbNull,sourceIp:null,sourceBasis:"expired"},
  }).catch(()=>console.warn("[ocula] attack trace expiry failed"));
  state.attackExpiry=setInterval(expire,3600000);
  state.attackExpiry.unref();
  void expire();
}
