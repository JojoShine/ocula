export const missingLabels={
  external:"仅外部摘要", uncollected:"已关联访问 · 无可用报文",
  expired:"报文已过期", pending:"等待补传", failed:"补传超时 · 未留存",
  summary:"仅有摘要", missing:"报文未留存", removed:"快照已移除",
};

export function missingPacketState(meta:unknown,expiresAt?:Date|null,hasSummary=false):keyof typeof missingLabels {
  const now=Date.now();
  if(expiresAt && +expiresAt<=now)return "expired";
  if(meta && typeof meta==="object"){
    if("snapshotExpiresAt" in meta && typeof meta.snapshotExpiresAt==="number" && meta.snapshotExpiresAt<=now)return "expired";
    if("businessSnapshot" in meta && meta.businessSnapshot===true)return "removed";
    if("businessPendingUntil" in meta && typeof meta.businessPendingUntil==="number")
      return meta.businessPendingUntil>now?"pending":"failed";
    if("behavior" in meta || "externalAlert" in meta)return "summary";
  }
  return hasSummary?"summary":"missing";
}
