"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Maximize2,
  Minimize2,
} from "lucide-react";
import {
  formatPacketByteSize,
  formatRawHttpRequest,
  formatRawHttpResponse,
  getUtf8ByteLength,
  hasRawHttpPacket,
  requestPacketSections,
} from "@/lib/request-packet";
import type { RawHttpPacketDTO } from "@/lib/ui-types";

export interface RequestPacketViewProps {
  method: string;
  path: string;
  request?: unknown;
  businessPacket?: RawHttpPacketDTO | null;
  maskedPacket?: boolean;
  filteredPacket?: boolean;
  rawPacket?: RawHttpPacketDTO | null;
  httpStatus?: number;
  maskedResponseSnippet?: string | null;
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to legacy textarea copy fallback for non-HTTPS contexts
    }
  }
  if (typeof document === "undefined") return false;
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    textarea.style.pointerEvents = "none";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

function formatFallbackSnippet(snippet: string | null | undefined): string {
  if (!snippet) return "";
  const trimmed = snippet.trim();
  if (!trimmed) return "";
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return snippet;
  }
}

interface HttpPacketPanelProps {
  direction: "request" | "response";
  title: string;
  subtitle: string;
  content: string;
  emptyPlaceholder: string;
  copyLabel: string;
  prettyJson: boolean;
  onPrettyJsonChange: (pretty: boolean) => void;
  expanded: boolean;
  onExpandedChange: (expanded: boolean) => void;
}

function HttpPacketPanel({
  direction,
  title,
  subtitle,
  content,
  emptyPlaceholder,
  copyLabel,
  prettyJson,
  onPrettyJsonChange,
  expanded,
  onExpandedChange,
}: HttpPacketPanelProps) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const byteLength = getUtf8ByteLength(content);
  const displayContent = content || emptyPlaceholder;

  const handleCopy = async () => {
    if (!content) return;
    const ok = await copyTextToClipboard(content);
    if (!ok) return;
    setCopied(true);
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setCopied(false);
      timerRef.current = null;
    }, 1800);
  };

  const DirectionIcon = direction === "request" ? ArrowUpRight : ArrowDownLeft;

  return (
    <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/90 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/90">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <DirectionIcon className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
            {title}
          </span>
          <span className="rounded border border-cyan-200 bg-cyan-50 px-1.5 py-0.5 font-mono text-[11px] font-medium text-cyan-800 dark:border-cyan-800/80 dark:bg-cyan-950/60 dark:text-cyan-300">
            {subtitle}
          </span>
          <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
            {formatPacketByteSize(byteLength)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div
            role="group"
            aria-label={`${title}格式切换`}
            className="inline-flex overflow-hidden rounded-lg border border-slate-200 bg-white p-0.5 dark:border-slate-700 dark:bg-slate-950"
          >
            <button
              type="button"
              onClick={() => onPrettyJsonChange(false)}
              className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors ${
                !prettyJson
                  ? "bg-cyan-600 text-white shadow-xs dark:bg-cyan-600 dark:text-white"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
              }`}
            >
              原样
            </button>
            <button
              type="button"
              onClick={() => onPrettyJsonChange(true)}
              className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors ${
                prettyJson
                  ? "bg-cyan-600 text-white shadow-xs dark:bg-cyan-600 dark:text-white"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
              }`}
            >
              格式化 JSON
            </button>
          </div>

          <button
            type="button"
            onClick={() => onExpandedChange(!expanded)}
            className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition-colors ${
              expanded
                ? "border-cyan-300 bg-cyan-50 text-cyan-800 hover:bg-cyan-100 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300 dark:hover:bg-cyan-900/60"
                : "border-slate-200 bg-white text-slate-700 hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:text-cyan-300"
            }`}
          >
            {expanded ? (
              <>
                <Minimize2 className="h-3 w-3" />
                恢复滚动
              </>
            ) : (
              <>
                <Maximize2 className="h-3 w-3" />
                展开全高
              </>
            )}
          </button>

          <button
            type="button"
            disabled={!content}
            onClick={() => void handleCopy()}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
              copied
                ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                : "border-cyan-300 bg-cyan-50/80 text-cyan-800 hover:bg-cyan-100 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-200 dark:hover:bg-cyan-900/70"
            }`}
          >
            {copied ? (
              <>
                <Check className="h-3 w-3" />
                已复制
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                {copyLabel}
              </>
            )}
          </button>
        </div>
      </div>

      <pre
        className={`${
          expanded ? "max-h-none overflow-x-auto" : "max-h-[420px] overflow-auto"
        } whitespace-pre-wrap break-all bg-slate-50/80 p-3.5 font-mono text-xs leading-relaxed text-slate-900 selection:bg-cyan-200/70 dark:bg-slate-950 dark:text-slate-100 dark:selection:bg-cyan-800/70`}
      >
        {displayContent}
      </pre>
    </section>
  );
}

function FallbackPacketBlock({ label, content }: { label: string; content: string }) {
  return (
    <section>
      <h4 className="mb-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
        {label}
      </h4>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-slate-200 bg-slate-50/80 p-3 font-mono text-xs leading-relaxed text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
        {content}
      </pre>
    </section>
  );
}

export function RequestPacketView({
  method,
  path,
  request,
  rawPacket,
  maskedPacket,
  filteredPacket,
  businessPacket,
  httpStatus,
  maskedResponseSnippet,
}: RequestPacketViewProps) {
  const [reqPretty, setReqPretty] = useState(false);
  const [resPretty, setResPretty] = useState(false);
  const [reqExpanded, setReqExpanded] = useState(false);
  const [resExpanded, setResExpanded] = useState(false);

  if (hasRawHttpPacket(rawPacket)) {
    const requestText = formatRawHttpRequest(rawPacket, {
      prettyJson: reqPretty,
      fallbackMethod: method,
      fallbackPath: path,
    });
    const responseText = formatRawHttpResponse(rawPacket, {
      prettyJson: resPretty,
      fallbackStatus: httpStatus,
    });

    return (
      <div className="space-y-4">
        {rawPacket.truncated && (
          <div className="flex items-center gap-2 rounded-lg border border-amber-300/90 bg-amber-50/90 px-3.5 py-2 text-xs font-medium text-amber-900 dark:border-amber-800/80 dark:bg-amber-950/40 dark:text-amber-200">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>{maskedPacket||filteredPacket?"部分内容因截断、大小限制或不支持的格式未保留。":"超过单条 128 KB 上限，已完整保留前段"}</span>
          </div>
        )}

        <HttpPacketPanel
          direction="request"
          title={maskedPacket?"请求报文（脱敏）":filteredPacket?"请求报文（业务字段明文）":"完整请求报文"}
          subtitle="HTTP Request"
          content={requestText}
          emptyPlaceholder="（无原始请求报文内容）"
          copyLabel="复制请求报文"
          prettyJson={reqPretty}
          onPrettyJsonChange={setReqPretty}
          expanded={reqExpanded}
          onExpandedChange={setReqExpanded}
        />

        <HttpPacketPanel
          direction="response"
          title={maskedPacket?"响应报文（脱敏）":filteredPacket?"响应报文（业务字段明文）":"完整响应报文"}
          subtitle="HTTP Response"
          content={responseText}
          emptyPlaceholder="（无原始响应报文内容）"
          copyLabel="复制响应报文"
          prettyJson={resPretty}
          onPrettyJsonChange={setResPretty}
          expanded={resExpanded}
          onExpandedChange={setResExpanded}
        />
      </div>
    );
  }

  const { headers, body } = requestPacketSections(request, businessPacket?.requestHeaders);
  const requestFields = formatFallbackSnippet(businessPacket?.requestBody);
  const responseFields = formatFallbackSnippet(businessPacket?.responseBody);
  const formattedMaskedResponse = formatFallbackSnippet(maskedResponseSnippet);

  const status = httpStatus ? "HTTP " + httpStatus : "未记录状态码";
  const queryKeys = request && typeof request === "object" && "queryKeys" in request && Array.isArray(request.queryKeys)
    ? request.queryKeys.filter((k): k is string => typeof k === "string" && /^[a-zA-Z0-9_.[\]-]{1,80}$/.test(k))
    : [];

  return (
    <div className="grid min-w-0 gap-4 md:grid-cols-2">
      <div className="min-w-0 space-y-3">
        <FallbackPacketBlock label="请求方法与路径" content={`${method} ${path.split(/[?#]/, 1)[0]}`} />
        {queryKeys.length > 0 && <FallbackPacketBlock label="查询参数名" content={queryKeys.join(", ")} />}
        <FallbackPacketBlock label={businessPacket?.requestHeaders ? "请求头" : "请求头（脱敏）"} content={headers} />
        <FallbackPacketBlock label={requestFields ? "请求体（业务字段）" : "请求体（脱敏字段结构）"} content={requestFields || body} />
      </div>
      <div className="min-w-0 space-y-3">
        <FallbackPacketBlock label="响应状态" content={status} />
        <FallbackPacketBlock label={responseFields ? "响应体（业务字段）" : "响应片段（脱敏）"}
          content={responseFields || formattedMaskedResponse || "这条证据未记录响应片段"} />
      </div>
    </div>
  );
}
