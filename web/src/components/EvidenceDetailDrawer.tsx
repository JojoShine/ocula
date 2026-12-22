"use client";

import { visibleResponseMatches } from "@/lib/request-packet";
import { mobileNumber } from "@/lib/bulk-evidence";
import { missingLabels } from "@/lib/packet-state";
import { CONFIDENCE, evidenceReview, evidenceAuthHint, historicalNumberLabel } from "@/lib/risk-review";
import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  Lock,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { ConfirmButton } from "@/components/ui/ConfirmDialog";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { BulkEvidence } from "./BulkEvidence";
import { RequestPacketView } from "@/components/RequestPacketView";
import {
  apiFetch,
  AUTH_TYPE_LABEL,
  formatDateTime,
  getDataTypeLabel,
  type FactEvidenceDTO,
  type ShredEvidenceResponse,
  type RawHttpPacketDTO,
  type RevealEvidenceResponse,
} from "@/lib/ui-types";

export interface EvidenceDetailDrawerProps {
  factId: string;
  endpointId: string;
  requestMethod: string;
  requestPath: string;
  evidences: FactEvidenceDTO[];
  selectedEvidenceId: string | null;
  onSelectEvidence: (evidenceId: string) => void;
  onClose: () => void;
  onEvidenceShredded?: (evidenceId: string) => void;
}

type SnapshotRequest = {id:string; mode:"snapshot"|"business"|"personal"};

interface FeedbackNotice {
  tone: "info" | "success" | "error";
  message: string;
}

function formatMaybeJson(raw: unknown): string {
  if (raw === null || raw === undefined) return "";
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return "";
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return raw;
    }
  }
  try {
    return JSON.stringify(raw, null, 2);
  } catch {
    return String(raw);
  }
}

// Work only with the projection returned by the audited read. Never interpolate a detector log.
function parameterPreview(packet:RawHttpPacketDTO,location?:string){
  const key=/^请求参数 · ([A-Za-z0-9_]+)$/.exec(location??"")?.[1];
  if(!key)return;
  const matches:string[]=[];
  function collect(v:unknown,depth=0){
    if(depth>16 || !v || typeof v!=="object" || matches.length>1)return;
    for(const [k,value] of Object.entries(v)){
      if(k===key && (typeof value==="string"||typeof value==="number"))matches.push(String(value));
      else collect(value,depth+1);
    }
  }
  for(const text of [packet.queryString,packet.requestBody]){
    if(!text)continue;
    if(/^\s*[\[{]/.test(text)){
      try{collect(JSON.parse(text));}catch{return;}
    }else matches.push(...new URLSearchParams(text).getAll(key));
  }
  if(matches.length===1)return key+" = "+matches[0].slice(0,80);
}

export function EvidenceDetailDrawer({
  factId,
  endpointId,
  requestMethod,
  requestPath,
  evidences,
  selectedEvidenceId,
  onSelectEvidence,
  onClose,
  onEvidenceShredded,
}: EvidenceDetailDrawerProps) {
  const [revealed, setRevealed] = useState<(SnapshotRequest & {packet:RawHttpPacketDTO;expiresAt:string|null})|null>(null);
  const [requested, setRequested] = useState<SnapshotRequest|null>(null);
  const [revealing,setRevealing] = useState(false);
  const [shredding, setShredding] = useState(false);
  const [shreddedIds, setShreddedIds] = useState<Record<string, boolean>>({});
  const [feedbackNotice, setFeedbackNotice] = useState<FeedbackNotice | null>(
    null
  );
  const reqSeqRef = useRef(0);

  const index = selectedEvidenceId
    ? evidences.findIndex((ev) => ev.id === selectedEvidenceId)
    : -1;
  const evidence = index >= 0 ? evidences[index] : null;
  const total = evidences.length;
  const [body, setBody] = useState<{ id: string; maskedRequestJson: unknown; maskedResponseSnippet: string | null }>();
  const [bodyError, setBodyError] = useState("");
  const evidenceId = evidence?.id;
  const externalPacket = evidence?.external?.packetId;
  useEffect(() => {
    setBody(undefined);
    setBodyError("");
    if (!evidenceId) return;
    const controller = new AbortController();
    apiFetch<{ evidence: NonNullable<typeof body> }>(
      `/api/v1/facts/${encodeURIComponent(factId)}?evidenceId=${encodeURIComponent(evidenceId)}`,
      { signal: controller.signal, cache: "no-store" }
    ).then(result => {
      if (!controller.signal.aborted && result.evidence.id === evidenceId) setBody(result.evidence);
    }).catch(err => {
      if (!controller.signal.aborted) setBodyError(err instanceof Error ? err.message : "证据读取失败");
    });
    return () => controller.abort();
  }, [factId, evidenceId]);

  const isLocallyShredded = Boolean(evidence && shreddedIds[evidence.id]);
  const hasPacket = Boolean(evidence?.packetAvailable && !isLocallyShredded);
  const hasBusiness = Boolean(evidence?.businessAvailable && !isLocallyShredded);
  const isFullRawSnapshot = Boolean(!isLocallyShredded && !hasPacket && !hasBusiness && evidence?.ephemeralAvailable);
  const hasSnapshot = Boolean(!isLocallyShredded && (hasPacket || hasBusiness || evidence?.ephemeralAvailable));
  const autoRevealedRef = useRef<string | null>(null);

  useEffect(() => {
    setShreddedIds({});
  }, [factId]);

  useEffect(() => {
    reqSeqRef.current += 1;
    setFeedbackNotice(null);
    setShredding(false);
    setRequested(null);
    setRevealed(null);
    setRevealing(false);
    return () => { reqSeqRef.current += 1; };
  }, [factId, selectedEvidenceId]);

  useEffect(() => {
    if (!isFullRawSnapshot || !selectedEvidenceId) {
      if (!selectedEvidenceId) autoRevealedRef.current = null;
      return;
    }
    const key = `${factId}:${selectedEvidenceId}`;
    if (autoRevealedRef.current === key) return;
    autoRevealedRef.current = key;
    setRequested({ id: selectedEvidenceId, mode: "snapshot" });
  }, [factId, selectedEvidenceId, isFullRawSnapshot]);

  useEffect(()=>{
    if (!revealed || isFullRawSnapshot) return;
    const expiresAt = revealed.expiresAt ?? evidence?.ephemeralExpiresAt;
    const remaining = expiresAt ? Date.parse(expiresAt)-Date.now() : 60000;
    const timer = window.setTimeout(()=>setRevealed(null),Math.min(60000,Math.max(0,remaining)));
    return ()=>window.clearTimeout(timer);
  },[revealed,evidence?.ephemeralExpiresAt,isFullRawSnapshot]);

  useEffect(() => {
    if (!evidence) return;
    const hide = () => {
      if (!document.hidden || isFullRawSnapshot) return;
      // Cancel an in-flight read without discarding the result of a pending deletion.
      if (requested) reqSeqRef.current += 1;
      setRequested(null);
      setRevealing(false);
      setRevealed(null);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [evidence, onClose, requested, isFullRawSnapshot]);

  useEffect(() => {
    if (!hasSnapshot || !selectedEvidenceId || requested?.id !== selectedEvidenceId) {
      if (!hasSnapshot) setRevealed(null);
      setRevealing(false);
      return;
    }
    const controller = new AbortController();
    const seq = ++reqSeqRef.current;
    setRevealing(true);
    setFeedbackNotice(null);
    const isCurrent = () => !controller.signal.aborted && seq === reqSeqRef.current;
    async function loadSnapshot(request:SnapshotRequest) {
      try {
        if (request.mode !== "snapshot" || externalPacket) {
          // The endpoint API checks the current Agent and business scope for this exact evidence.
          const result = await apiFetch<{packet:RawHttpPacketDTO;expiresAt:string|null}>(
            `/api/v1/endpoints/${encodeURIComponent(endpointId)}/packets`,
            { method:"POST", signal:controller.signal, cache:"no-store",
              body:JSON.stringify({evidenceId:externalPacket??request.id,
                mode:request.mode==="snapshot"?"masked":request.mode,
                ...(externalPacket&&{externalEvidenceId:request.id})}) }
          );
          if (isCurrent() && !document.hidden) setRevealed({...request,packet:result.packet,expiresAt:result.expiresAt});
          return;
        }
        const result = await apiFetch<RevealEvidenceResponse>(
          `/api/v1/facts/${factId}/evidences/${selectedEvidenceId}/reveal`,
          { method: "POST", signal: controller.signal, cache: "no-store" }
        );
        if (!isCurrent() || (!isFullRawSnapshot && document.hidden)) return;
        if (!result.available || result.evidenceId !== selectedEvidenceId || !result.raw) {
          throw new Error("快照已失效或不可用");
        }
        setRevealed({...request,packet:result.raw,expiresAt:result.expiresAt});
      } catch (error) {
        if (isCurrent()) setFeedbackNotice({ tone: "error", message: error instanceof Error ? error.message : "读取失败" });
      } finally {
        if (isCurrent()) {
          setRevealing(false);
          setRequested(null);
        }
      }
    }
    void loadSnapshot(requested);
    return () => controller.abort();
  }, [factId, endpointId, selectedEvidenceId, hasSnapshot, requested, isFullRawSnapshot, externalPacket]);

  if (!evidence || typeof document === "undefined") return null;

  const review = evidenceReview(evidence.summary);
  const shown = hasSnapshot && revealed?.id === evidence.id ? revealed.packet : null;
  const filtered = !!shown && hasPacket && revealed?.mode !== "snapshot";
  const preview=shown&&evidence.external?parameterPreview(shown,evidence.external.location):undefined;
  const pendingAutoReveal = isFullRawSnapshot && !shown && (revealing || requested?.id === evidence.id);
  const personal = hasPacket && revealed?.mode==="personal" ? shown : null;
  const matches = personal ? visibleResponseMatches(personal.responseBody,evidence.matchedPaths) : [];
  const phones = evidence.matchedDataTypes.includes("cn_phone");
  const visiblePhones = personal && phones && evidence.matchedDataTypes.length===1
    ? new Set(matches.map(hit=>mobileNumber(hit.value)).filter(Boolean)).size : undefined;
  const snapshotLabel = hasPacket ? "查看脱敏报文" : hasBusiness ? "查看业务明文" : "查看报文明文";
  const viewLabel = hasPacket
    ? !shown ? "按权限查看" : filtered ? (revealed?.mode==="personal" ? "敏感业务字段" : "普通业务字段") : "脱敏报文"
    : isFullRawSnapshot
      ? shown ? "完整明文" : revealing ? "读取报文中…" : "完整报文"
      : shown ? "明文展示中" : "明文可查";
  const toggle = (mode:SnapshotRequest["mode"]) => {
    setRevealed(null);
    if (!shown || revealed?.mode !== mode) setRequested({id:evidence.id,mode});
  };
  const storageMode = isLocallyShredded
    ? "none"
    : evidence.rawStorageMode ??
      (hasSnapshot ? "database_encrypted" : "none");
  const expiresAt = isLocallyShredded
    ? null
    : (evidence.ephemeralExpiresAt ?? null);
  const retentionLabel = expiresAt
    ? `保留至 ${formatDateTime(expiresAt)}`
    : "永久保留";
  const storageLabel =
    storageMode === "memory"
      ? "内存暂存 · 完整报文"
      : "AES-256-GCM 加密持久化 · 完整报文";

  const handleShred = async () => {
    const seq = ++reqSeqRef.current;
    setShredding(true);
    setFeedbackNotice(null);
    try {
      await apiFetch<ShredEvidenceResponse>(
        `/api/v1/facts/${factId}/evidences/${evidence.id}/reveal`,
        { method: "DELETE" }
      );
      if (reqSeqRef.current !== seq) return;
      setRevealed(null);
      setShreddedIds((prev) => ({ ...prev, [evidence.id]: true }));
      setFeedbackNotice({
        tone: "success",
        message:
          "已手动销毁该证据的加密原始快照，当前及后续均不可再查看完整报文。",
      });
      onEvidenceShredded?.(evidence.id);
    } catch (err) {
      if (reqSeqRef.current !== seq) return;
      setFeedbackNotice({
        tone: "error",
        message:
          err instanceof Error ? err.message : "销毁原始快照失败，请稍后重试",
      });
    } finally {
      if (reqSeqRef.current === seq) setShredding(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="证据详情抽屉"
      onClick={onClose}
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/45"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-4xl flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="flex shrink-0 flex-wrap items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="min-w-0 space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-slate-100">
              <span>
                证据详情 · 第 {index + 1} / {total} 条
              </span>
              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                命中 {evidence.matchedCount} 条
              </span>
              {hasSnapshot && (
                <span className="rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 text-[11px] font-semibold text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300">
                  {viewLabel}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
              <span className="inline-flex items-center gap-1 font-medium text-slate-800 dark:text-slate-100">
                <Clock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                {formatDateTime(evidence.occurredAt)}
              </span>
              <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                {evidence.httpStatus?"HTTP "+evidence.httpStatus:"未提供状态码"}
              </span>
              <span>
                鉴权：{(evidence.authType==="none" ? evidenceAuthHint(evidence.summary) : undefined) ?? AUTH_TYPE_LABEL[evidence.authType] ?? evidence.authType}
              </span>
              {evidence.sourceIp && (
                <span className="font-mono">IP: {evidence.sourceIp}</span>
              )}
              {evidence.actorHash && (
                <span className="font-mono">
                  Actor: {evidence.actorHash.slice(0, 12)}
                </span>
              )}
              {evidence.agent?.name && (
                <span className="text-slate-500 dark:text-slate-400">
                  探针：{evidence.agent.name}
                </span>
              )}
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={index <= 0}
              onClick={() =>
                index > 0 && onSelectEvidence(evidences[index - 1].id)
              }
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:border-cyan-400 hover:text-cyan-700 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:text-cyan-300"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              上一条
            </button>
            <button
              type="button"
              disabled={index >= total - 1}
              onClick={() =>
                index < total - 1 && onSelectEvidence(evidences[index + 1].id)
              }
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:border-cyan-400 hover:text-cyan-700 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:text-cyan-300"
            >
              下一条
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="关闭证据详情"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
          {evidence.bulk && <BulkEvidence evidence={evidence} />}
          {evidence.external && <section className="space-y-1.5 rounded-lg border border-slate-200 p-3 text-sm leading-6 dark:border-slate-800">
            <h4 className="font-semibold">命中位置 · {evidence.external.location??"来源未提供具体字段"}</h4>
            {preview&&<code className="block break-all rounded bg-slate-100 px-2 py-1 text-xs dark:bg-slate-900">{preview}</code>}
            <p>{evidence.external.signal}</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">{evidence.external.check}</p>
            {externalPacket&&<p className="text-xs text-cyan-700 dark:text-cyan-400">
              {externalPacket===evidence.id?"仅保留送检的过滤字段，无法还原原始字节。":"按访问 ID 精确关联，沿用原快照的授权和保留期限。"}
            </p>}
          </section>}
          {feedbackNotice && (
            <div
              className={`flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs font-medium ${
                feedbackNotice.tone === "success"
                  ? "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
                  : feedbackNotice.tone === "error"
                    ? "border-rose-300 bg-rose-50 text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
                    : "border-cyan-300 bg-cyan-50 text-cyan-800 dark:border-cyan-800/80 dark:bg-cyan-950/60 dark:text-cyan-300"
              }`}
            >
              <span>{feedbackNotice.message}</span>
            </div>
          )}

          {hasSnapshot ? (
            <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-cyan-300/90 bg-cyan-50/70 px-3.5 py-2.5 text-xs text-cyan-950 dark:border-cyan-800/80 dark:bg-cyan-950/40 dark:text-cyan-100">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-cyan-700 dark:text-cyan-400" />
                  {evidence.external?.source ?? (hasPacket ? "请求与响应 · 加密保存" : hasBusiness ? "业务字段快照 · 加密保存" : storageLabel)}
                  {!hasPacket && <TermTooltip termKey="ephemeral_plaintext" />}
                </span>
                <span className="rounded border border-cyan-300 bg-white/85 px-2 py-0.5 text-[11px] font-medium text-cyan-900 dark:border-cyan-800 dark:bg-cyan-950/80 dark:text-cyan-200">
                  {retentionLabel}
                </span>
              </div>

              <button type="button" disabled={revealing || shredding} onClick={() => toggle("snapshot")}
                aria-pressed={!!shown && !filtered}
                className="rounded-md border border-cyan-500 px-3 py-2 text-xs font-semibold hover:bg-cyan-500/10 disabled:opacity-50 aria-pressed:bg-cyan-700 aria-pressed:text-white">
                {shown && !filtered ? (hasPacket?"收起报文":"隐藏明文") : revealing && requested?.mode==="snapshot" ? "正在读取…" : snapshotLabel}
              </button>
              {hasPacket && (["business","personal"] as const).map(mode=>(
                <button key={mode} type="button" disabled={revealing || shredding} onClick={()=>toggle(mode)}
                  aria-pressed={!!shown && revealed?.mode===mode}
                  className="rounded-md border border-cyan-500 px-3 py-2 text-xs font-semibold hover:bg-cyan-500/10 disabled:opacity-50 aria-pressed:bg-cyan-700 aria-pressed:text-white">
                  {shown && revealed?.mode===mode ? "隐藏明文" : revealing && requested?.mode===mode ? "正在读取…" : mode==="business" ? "查看普通业务字段" : phones ? "查看敏感业务字段 · 核对手机号" : "查看敏感业务字段"}
                </button>
              ))}
              {(!externalPacket||externalPacket===evidence.id)&&<ConfirmButton compact key={evidence.id} disabled={shredding || revealing} title="销毁原始快照？"
                target={requestMethod+" "+requestPath+" · "+formatDateTime(evidence.occurredAt)}
                description="加密快照将永久删除，之后只能查看脱敏摘要，无法恢复完整报文。"
                confirmLabel="销毁快照" onConfirm={()=>void handleShred()}>
                <Trash2 className="h-3 w-3" />
                {shredding ? "销毁中..." : "销毁原始快照"}
              </ConfirmButton>}
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-100/80 px-3.5 py-2.5 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950/80 dark:text-slate-300">
              <Lock className="h-3.5 w-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
              <span>
                {isLocallyShredded?"快照已销毁":missingLabels[evidence.unavailable??"summary"]}。
                {evidence.unavailable==="pending"?"请稍后重新打开该风险查看。":"下方仅展示已记录的脱敏信息，无法从摘要恢复正文。"}
              </span>
            </div>
          )}

          {review && evidence.matchedDataTypes.some(t => ["secret_key","private_key","aws_ak","aliyun_ak","jwt"].includes(t)) && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm leading-6 text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              <strong className="mr-2">判定依据 · {CONFIDENCE[review.confidence]}</strong>
              {review.reason}
            </div>
          )}

          {(evidence.matchedDataTypes.length > 0 ||
            evidence.matchedPaths.length > 0) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {evidence.matchedDataTypes.map((dt) => (
                <span
                  key={dt}
                  className="rounded border border-rose-300 bg-rose-100 px-2 py-0.5 text-[11px] font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300"
                >
                  {dt==="private_key" ? "私钥特征" : historicalNumberLabel(dt,evidence.matchedPaths) ?? getDataTypeLabel(dt)}
                </span>
              ))}
              {evidence.matchedPaths.map((p) => (
                <span
                  key={p}
                  className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
                >
                  {p === "$raw" ? "正文（无字段路径）" : p}
                </span>
              ))}
            </div>
          )}

          {hasPacket && <div className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
            {personal && evidence.matchedPaths.length>0 ? (
              <section className="space-y-2 rounded-lg border border-cyan-300 bg-cyan-50/70 p-3 dark:border-cyan-800 dark:bg-cyan-950/40">
                <strong>响应命中字段 · 可核对 {matches.length} 处</strong>
                {visiblePhones!==undefined && <p className="font-semibold">
                  可见手机号去重后 {visiblePhones} 个
                  {evidence.bulk?.phones?.distinct && <> · 本次检测到 {evidence.bulk.phones.distinct} 个</>}
                </p>}
                {matches.length ? <>
                  <div className="max-h-60 divide-y divide-cyan-700/20 overflow-auto font-mono">
                    {matches.map(({path,value},i)=><div key={i} className="flex flex-wrap justify-between gap-2 py-1.5">
                      <span className="break-all">{path}</span>
                      <span className="break-all font-semibold text-slate-950 dark:text-white">{value}</span>
                    </div>)}
                  </div>
                  <p>按可见位置列出，重复值会分别显示。规则命中数可能已去重。</p>
                </> : <p>{personal.truncated ? "本次快照不完整。" : ""}当前响应中没有可展示的命中值。请核对字段路径和留存范围，或查看同接口其他样本。</p>}
              </section>
            ) : !personal && <p>{shown ? "当前为"+viewLabel+"，手机号等敏感值仍会遮蔽。" : ""}核对手机号、身份证号或订单编号，请点「查看敏感业务字段」。</p>}
            {personal && phones && <p>手机号须单独保存在字段中。混合文本和采集时已过滤的内容无法在此展示。</p>}
            <p>仅展示已留存且符合授权和格式要求的值。凭据始终遮蔽。查看留审计，60 秒后自动隐藏。</p>
          </div>}
          {hasBusiness && <p className="text-xs text-slate-600 dark:text-slate-300">
            仅展示已记录的普通请求头和业务字段，凭证始终隐藏。每次读取均记录审计，原值将在 60 秒后隐藏。
          </p>}
          {bodyError ? <p role="alert" className="text-rose-500">{bodyError}</p> :
          body?.id !== evidence.id || pendingAutoReveal ? <p role="status">正在读取本条证据…</p> :
          !shown && body.maskedRequestJson && typeof body.maskedRequestJson==="object" && "externalAlert" in body.maskedRequestJson ?
            <p className="break-all text-sm leading-6">第三方告警 · {String(body.maskedRequestJson.externalAlert).slice(0,12)}<br/>{review?.reason}{hasPacket&&" 可选择上方查看脱敏报文核对本次请求。"}</p> :
          <RequestPacketView
            key={evidence.id}
            method={requestMethod}
            path={requestPath}
            request={body.maskedRequestJson}
            maskedPacket={hasPacket && !filtered}
            filteredPacket={filtered}
            rawPacket={hasBusiness ? null : shown}
            businessPacket={hasBusiness ? shown : null}
            httpStatus={evidence.httpStatus}
            maskedResponseSnippet={body.maskedResponseSnippet}
          />}

          {hasSnapshot && body?.id === evidence.id && (
            <details className="rounded-xl border border-slate-200 bg-slate-50/50 dark:border-slate-800 dark:bg-slate-950/50">
              <summary className="cursor-pointer select-none px-4 py-2.5 text-xs font-semibold text-slate-700 hover:text-cyan-700 dark:text-slate-300 dark:hover:text-cyan-300">
                脱敏摘要与命中特征（排查规则命中字段用）
              </summary>
              <div className="space-y-3 border-t border-slate-200 p-4 dark:border-slate-800">
                <div>
                  <div className="mb-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                    请求摘要（脱敏特征 JSON）
                  </div>
                  <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-slate-200 bg-white p-3 font-mono text-xs leading-relaxed text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
                    {formatMaybeJson(body.maskedRequestJson ?? {}) ||
                      "（无脱敏请求特征）"}
                  </pre>
                </div>
                <div>
                  <div className="mb-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                    响应片段（脱敏）
                  </div>
                  <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-slate-200 bg-white p-3 font-mono text-xs leading-relaxed text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
                    {formatMaybeJson(body.maskedResponseSnippet) ||
                      "（无脱敏响应片段）"}
                  </pre>
                </div>
              </div>
            </details>
          )}
        </div>
      </div>
    </div>,
    document.body
  );
}
