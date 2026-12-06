"use client";

import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  Eye,
  EyeOff,
  Lock,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { TermTooltip } from "@/components/ui/TermTooltip";
import {
  ApiError,
  apiFetch,
  AUTH_TYPE_LABEL,
  formatDateTime,
  getDataTypeLabel,
  type FactEvidenceDTO,
  type RevealEvidenceResponse,
  type ShredEvidenceResponse,
} from "@/lib/ui-types";

export interface EvidenceDetailDrawerProps {
  factId: string;
  evidences: FactEvidenceDTO[];
  selectedEvidenceId: string | null;
  onSelectEvidence: (evidenceId: string) => void;
  onClose: () => void;
}

interface RevealedState {
  evidenceId: string;
  requestSnippet: string;
  responseSnippet: string;
  expiresAt: string | null;
  storage: "database_encrypted" | "memory";
}

interface FeedbackNotice {
  tone: "info" | "success" | "error";
  message: string;
}

const UNAVAILABLE_COPY =
  "该证据未保存原始快照，或已过保留期 / 已手动销毁；新捕获的被动流量与主动自查证据均支持加密持久化查看。";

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

export function EvidenceDetailDrawer({
  factId,
  evidences,
  selectedEvidenceId,
  onSelectEvidence,
  onClose,
}: EvidenceDetailDrawerProps) {
  const [revealed, setRevealed] = useState<RevealedState | null>(null);
  const [revealing, setRevealing] = useState(false);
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
  const activeReveal =
    evidence && revealed?.evidenceId === evidence.id ? revealed : null;

  useEffect(() => {
    reqSeqRef.current += 1;
    setRevealed(null);
    setFeedbackNotice(null);
    setRevealing(false);
    setShredding(false);
  }, [factId, selectedEvidenceId]);

  useEffect(() => {
    if (!evidence) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [evidence, onClose]);

  if (!evidence || typeof document === "undefined") return null;

  const isLocallyUnavailable = Boolean(shreddedIds[evidence.id]);
  const isAvailable =
    !isLocallyUnavailable &&
    (evidence.ephemeralAvailable ?? evidence.hasEphemeralPlaintext ?? false);
  const storageMode = isLocallyUnavailable
    ? "none"
    : activeReveal?.storage ??
      evidence.rawStorageMode ??
      (isAvailable ? "database_encrypted" : "none");
  const expiresAt = isLocallyUnavailable
    ? null
    : activeReveal !== null
      ? activeReveal.expiresAt
      : (evidence.ephemeralExpiresAt ?? null);
  const retentionLabel = expiresAt
    ? `保留至 ${formatDateTime(expiresAt)}`
    : "永久保留";
  const storageLabel =
    storageMode === "memory"
      ? "内存暂存"
      : "AES-256-GCM 加密持久化 · 重启不丢失";

  const handleReveal = async () => {
    const seq = ++reqSeqRef.current;
    setRevealing(true);
    setFeedbackNotice(null);
    try {
      const res = await apiFetch<RevealEvidenceResponse>(
        `/api/v1/facts/${factId}/evidences/${evidence.id}/reveal`,
        { method: "POST" }
      );
      if (reqSeqRef.current !== seq) return;
      if (res.available) {
        setRevealed({
          evidenceId: evidence.id,
          requestSnippet: res.requestSnippet ?? res.raw?.requestSnippet ?? "",
          responseSnippet:
            res.responseSnippet ?? res.raw?.responseSnippet ?? "",
          expiresAt: res.expiresAt ?? null,
          storage: res.storage ?? "database_encrypted",
        });
      } else {
        setRevealed(null);
        setShreddedIds((prev) => ({ ...prev, [evidence.id]: true }));
        setFeedbackNotice({
          tone: "error",
          message:
            res.reason ||
            "该证据的加密原始快照不存在、已超过保留期或已被手动销毁",
        });
      }
    } catch (err) {
      if (reqSeqRef.current !== seq) return;
      setRevealed(null);
      if (err instanceof ApiError && err.status === 404) {
        setShreddedIds((prev) => ({ ...prev, [evidence.id]: true }));
      }
      setFeedbackNotice({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "加密原始快照解密失败，请稍后重试",
      });
    } finally {
      if (reqSeqRef.current === seq) setRevealing(false);
    }
  };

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
        message: "已手动销毁该证据的加密原始快照，当前及后续均不可再解密查看。",
      });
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

  const preClass = (isPlain: boolean) =>
    `min-h-[260px] max-h-[420px] overflow-auto whitespace-pre-wrap break-all rounded-lg border p-3.5 font-mono text-xs leading-relaxed ${
      isPlain
        ? "border-amber-300 bg-amber-50/40 text-slate-900 dark:border-amber-800/80 dark:bg-amber-950/20 dark:text-amber-100"
        : "border-slate-200 bg-slate-50/70 text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200"
    }`;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="证据详情抽屉"
      onClick={onClose}
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/40"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-3xl flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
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
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
              <span className="inline-flex items-center gap-1 font-medium text-slate-800 dark:text-slate-100">
                <Clock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                {formatDateTime(evidence.occurredAt)}
              </span>
              <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                HTTP {evidence.httpStatus}
              </span>
              <span>
                鉴权：{AUTH_TYPE_LABEL[evidence.authType] ?? evidence.authType}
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
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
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
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              下一条
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
            {activeReveal ? (
              <button
                type="button"
                onClick={() => setRevealed(null)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-100 px-2.5 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-200 dark:border-amber-700 dark:bg-amber-950/80 dark:text-amber-200"
              >
                <EyeOff className="h-3.5 w-3.5" />
                隐藏明文
              </button>
            ) : isAvailable ? (
              <button
                type="button"
                disabled={revealing || shredding}
                onClick={() => void handleReveal()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-50 px-2.5 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-200"
              >
                <Eye className="h-3.5 w-3.5" />
                {revealing ? "解密中..." : "解密查看原始明文"}
              </button>
            ) : null}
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

          {isAvailable ? (
            <div
              className={`flex flex-wrap items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${
                activeReveal
                  ? "border-amber-300 bg-amber-50 text-amber-950 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-100"
                  : "border-emerald-300 bg-emerald-50/80 text-emerald-950 dark:border-emerald-800/80 dark:bg-emerald-950/40 dark:text-emerald-100"
              }`}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <ShieldCheck
                    className={`h-4 w-4 shrink-0 ${
                      activeReveal
                        ? "text-amber-700 dark:text-amber-300"
                        : "text-emerald-700 dark:text-emerald-400"
                    }`}
                  />
                  {storageLabel}
                  <TermTooltip termKey="ephemeral_plaintext" />
                </span>
                <span
                  className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                    activeReveal
                      ? "border-amber-300 bg-white/80 text-amber-900 dark:border-amber-700 dark:bg-amber-900/50 dark:text-amber-200"
                      : "border-emerald-300 bg-white/80 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/80 dark:text-emerald-200"
                  }`}
                >
                  {retentionLabel}
                </span>
                {activeReveal && (
                  <span className="rounded bg-amber-200/80 px-1.5 py-0.5 text-[11px] font-semibold text-amber-950 dark:bg-amber-900/70 dark:text-amber-100">
                    已解密展示（本次查看已记入审计日志）
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {activeReveal ? (
                  <button
                    type="button"
                    onClick={() => setRevealed(null)}
                    className="inline-flex items-center gap-1 rounded border border-amber-400 bg-white px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-amber-900/60 dark:text-amber-100 dark:hover:bg-amber-900"
                  >
                    <EyeOff className="h-3 w-3" />
                    隐藏明文
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={revealing || shredding}
                    onClick={() => void handleReveal()}
                    className="inline-flex items-center gap-1 rounded border border-amber-400 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-950 hover:bg-amber-100 disabled:opacity-50 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200 dark:hover:bg-amber-900/80"
                  >
                    <Eye className="h-3 w-3" />
                    {revealing ? "解密中..." : "解密查看原始明文"}
                  </button>
                )}
                <button
                  type="button"
                  disabled={shredding || revealing}
                  onClick={() => void handleShred()}
                  className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-800 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-200 dark:hover:bg-rose-900/80"
                >
                  <Trash2 className="h-3 w-3" />
                  {shredding ? "销毁中..." : "销毁原始快照"}
                </button>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-100/80 px-3.5 py-2.5 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950/80 dark:text-slate-300">
              <Lock className="h-3.5 w-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
              <span>{UNAVAILABLE_COPY}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-1.5">
            {evidence.matchedDataTypes.map((dt) => (
              <span
                key={dt}
                className="rounded border border-rose-300 bg-rose-100 px-2 py-0.5 text-[11px] font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300"
              >
                {getDataTypeLabel(dt)}
              </span>
            ))}
            {evidence.matchedPaths.map((p) => (
              <span
                key={p}
                className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
              >
                {p}
              </span>
            ))}
          </div>

          <div className="space-y-4">
            <div>
              <div className="mb-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                {activeReveal ? "请求摘要（解密原始明文）" : "请求摘要（脱敏）"}
              </div>
              <pre className={preClass(Boolean(activeReveal))}>
                {activeReveal
                  ? formatMaybeJson(activeReveal.requestSnippet) ||
                    "（无原始请求摘要）"
                  : formatMaybeJson(evidence.maskedRequestJson ?? {}) ||
                    "（无请求摘要）"}
              </pre>
            </div>
            <div>
              <div className="mb-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                {activeReveal ? "响应片段（解密原始明文）" : "响应片段（脱敏）"}
              </div>
              <pre className={preClass(Boolean(activeReveal))}>
                {activeReveal
                  ? formatMaybeJson(activeReveal.responseSnippet) ||
                    "（无原始响应片段）"
                  : formatMaybeJson(evidence.maskedResponseSnippet) ||
                    "（无响应正文片段）"}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
}
