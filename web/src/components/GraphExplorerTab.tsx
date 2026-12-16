"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Database,
  ExternalLink,
  Filter,
  GitBranch,
  Globe,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { Checkbox } from "@/components/ui/Input";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import {
  apiFetch,
  type AssetItemDTO,
  type GraphEdgeDTO,
  type GraphNodeDTO,
  type GraphNodeType,
  type GraphResponse,
  getDataTypeLabel,
  LEVEL_BADGE_CLASS,
  SEVERITY_BADGE_CLASS,
  SEVERITY_LABEL,
} from "@/lib/ui-types";

export interface GraphExplorerTabProps {
  sample?: {
    assets: Pick<AssetItemDTO, "id" | "host" | "serviceName">[];
    graph: (query: URLSearchParams) => GraphResponse;
  };
  initialAssetId?: string;
  initialDataType?: string;
  onSelectFact?: (factId: string) => void;
  onSelectAsset?: (assetId: string) => void;
}

const COLUMNS: { type: GraphNodeType; title: string; accent: string }[] = [
  { type: "asset", title: "资产 (Asset)", accent: "text-cyan-700 dark:text-cyan-300" },
  { type: "endpoint", title: "API 接口 (Endpoint)", accent: "text-teal-700 dark:text-teal-300" },
  { type: "sensitive_field", title: "敏感字段 (Field)", accent: "text-amber-700 dark:text-amber-300" },
  { type: "fact", title: "风险事实 (Fact)", accent: "text-rose-700 dark:text-rose-300" },
  { type: "rule", title: "风险知识库 (Rule)", accent: "text-emerald-700 dark:text-emerald-300" },
];

const DATA_TYPE_OPTIONS: { value: string; label: string }[] = [
  { value: "", label: "全部敏感类型" },
  { value: "china_id_card", label: "身份证号" },
  { value: "bank_card", label: "银行卡号" },
  { value: "cn_phone", label: "手机号" },
  { value: "aliyun_ak", label: "阿里云 AK" },
  { value: "aws_ak", label: "AWS AK" },
  { value: "private_key", label: "私钥" },
  { value: "secret_key", label: "密钥 / Secret" },
  { value: "jwt", label: "JWT 令牌" },
  { value: "password", label: "明文密码" },
  { value: "email", label: "电子邮箱" },
];

const SEVERITY_OPTIONS = [
  { value: "", label: "全部严重度" },
  { value: "critical", label: "严重 (critical)" },
  { value: "high", label: "高危 (high)" },
  { value: "medium", label: "中危 (medium)" },
  { value: "low", label: "低危 (low)" },
];

const RELATION_COLOR: Record<string, string> = {
  EXPOSES: "#64748b",
  FLOWS_DATA: "#d97706",
  HAS_FACT: "#e11d48",
  REFERENCES: "#059669",
};

const RELATION_LABEL: Record<string, string> = {
  EXPOSES: "暴露接口",
  FLOWS_DATA: "流转数据",
  HAS_FACT: "触发事实",
  REFERENCES: "命中规则",
};

const NODE_W = 196;
const NODE_H = 66;
const COL_STEP = 240;
const ROW_STEP = 86;
const PAD_X = 24;
const PAD_Y = 56;

function nodeTypeIcon(type: GraphNodeType) {
  switch (type) {
    case "asset":
      return <Globe className="h-3.5 w-3.5 shrink-0 text-cyan-600 dark:text-cyan-400" />;
    case "endpoint":
      return <GitBranch className="h-3.5 w-3.5 shrink-0 text-teal-600 dark:text-teal-400" />;
    case "sensitive_field":
      return <Database className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />;
    case "fact":
      return <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-600 dark:text-rose-400" />;
    case "rule":
      return <BookOpen className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />;
  }
}

export default function GraphExplorerTab({
  sample,
  initialAssetId,
  initialDataType,
  onSelectFact,
  onSelectAsset,
}: GraphExplorerTabProps) {
  const [assetId, setAssetId] = useState(initialAssetId ?? "");
  const [dataType, setDataType] = useState(initialDataType ?? "");
  const [severity, setSeverity] = useState("");
  const [includeHistory, setIncludeHistory] = useState(false);
  const [shadowOnly, setShadowOnly] = useState(false);

  const [assets, setAssets] = useState<Pick<AssetItemDTO, "id" | "host" | "serviceName">[]>([]);
  const [graph, setGraph] = useState<GraphResponse>({ nodes: [], edges: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    if (initialAssetId !== undefined) setAssetId(initialAssetId);
  }, [initialAssetId]);

  useEffect(() => {
    if (initialDataType !== undefined) setDataType(initialDataType);
  }, [initialDataType]);

  useEffect(() => {
    if (sample) { setAssets(sample.assets); return; }
    let active = true;
    apiFetch<{assets: typeof assets}>("/api/v1/assets?view=options&limit=200")
      .then((res) => {
        if (active) setAssets(res.assets ?? []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [sample]);

  const fetchGraph = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (assetId) qs.set("assetId", assetId);
      if (dataType) qs.set("dataType", dataType);
      if (severity) qs.set("severity", severity);
      if (!includeHistory) qs.set("status", "active");
      if (shadowOnly) qs.set("shadowOnly", "true");
      qs.set("limit", "180");
      const res = sample ? sample.graph(qs) : await apiFetch<GraphResponse>(`/api/v1/graph?${qs.toString()}`);
      setGraph({ nodes: res.nodes ?? [], edges: res.edges ?? [] });
      setSelectedId((prev) =>
        prev && res.nodes?.some((n) => n.id === prev) ? prev : null
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "加载图谱失败");
    } finally {
      setLoading(false);
    }
  }, [assetId, dataType, severity, shadowOnly, includeHistory, sample]);

  useEffect(() => {
    void fetchGraph();
  }, [fetchGraph]);

  const { nodeMap, positions, canvasWidth, canvasHeight, columnCounts } = useMemo(() => {
    const map = new Map<string, GraphNodeDTO>();
    const buckets: Record<GraphNodeType, GraphNodeDTO[]> = {
      asset: [],
      endpoint: [],
      sensitive_field: [],
      fact: [],
      rule: [],
    };
    for (const n of graph.nodes) {
      map.set(n.id, n);
      if (buckets[n.nodeType]) buckets[n.nodeType].push(n);
    }
    const pos = new Map<string, { x: number; y: number }>();
    let maxRows = 1;
    COLUMNS.forEach((col, colIndex) => {
      const list = buckets[col.type];
      if (list.length > maxRows) maxRows = list.length;
      const x = colIndex * COL_STEP + PAD_X;
      list.forEach((node, rowIndex) => {
        pos.set(node.id, { x, y: rowIndex * ROW_STEP + PAD_Y });
      });
    });
    const contentBottom = PAD_Y + (maxRows - 1) * ROW_STEP + NODE_H;
    return {
      nodeMap: map,
      positions: pos,
      canvasWidth: (COLUMNS.length - 1) * COL_STEP + PAD_X + NODE_W + 32,
      canvasHeight: contentBottom + 24,
      columnCounts: Object.fromEntries(
        COLUMNS.map((c) => [c.type, buckets[c.type].length])
      ) as Record<GraphNodeType, number>,
    };
  }, [graph.nodes]);

  const { highlightNodes, highlightEdges, upstreamEdges, downstreamEdges } = useMemo(() => {
    const outAdj = new Map<string, GraphEdgeDTO[]>();
    const inAdj = new Map<string, GraphEdgeDTO[]>();
    for (const edge of graph.edges) {
      const outs = outAdj.get(edge.source) ?? [];
      outs.push(edge);
      outAdj.set(edge.source, outs);
      const ins = inAdj.get(edge.target) ?? [];
      ins.push(edge);
      inAdj.set(edge.target, ins);
    }

    if (!selectedId || !nodeMap.has(selectedId)) {
      return {
        highlightNodes: null as Set<string> | null,
        highlightEdges: null as Set<string> | null,
        upstreamEdges: [] as GraphEdgeDTO[],
        downstreamEdges: [] as GraphEdgeDTO[],
      };
    }

    const hNodes = new Set<string>([selectedId]);
    const hEdges = new Set<string>();

    const walk = (adj: Map<string, GraphEdgeDTO[]>, nextKey: "source" | "target") => {
      const queue = [selectedId];
      const visited = new Set<string>([selectedId]);
      while (queue.length > 0) {
        const cur = queue.shift()!;
        for (const edge of adj.get(cur) ?? []) {
          hEdges.add(edge.id);
          const nxt = edge[nextKey];
          hNodes.add(nxt);
          if (!visited.has(nxt)) {
            visited.add(nxt);
            queue.push(nxt);
          }
        }
      }
    };

    walk(inAdj, "source");
    walk(outAdj, "target");

    return {
      highlightNodes: hNodes,
      highlightEdges: hEdges,
      upstreamEdges: inAdj.get(selectedId) ?? [],
      downstreamEdges: outAdj.get(selectedId) ?? [],
    };
  }, [graph.edges, nodeMap, selectedId]);

  const selectedNode = selectedId ? nodeMap.get(selectedId) ?? null : null;

  const resetFilters = () => {
    setAssetId("");
    setDataType("");
    setSeverity("");
    setIncludeHistory(false);
    setShadowOnly(false);
    setSelectedId(null);
  };

  const assetOptions = useMemo<SelectOption<string>[]>(
    () => [
      { value: "", label: "全部资产" },
      ...assets.map((a) => ({
        value: a.id,
        label: a.serviceName ? `${a.serviceName} (${a.host})` : a.host,
      })),
    ],
    [assets]
  );

  const dataTypeList = useMemo<SelectOption<string>[]>(() => {
    if (!dataType || DATA_TYPE_OPTIONS.some((o) => o.value === dataType)) {
      return DATA_TYPE_OPTIONS;
    }
    return [...DATA_TYPE_OPTIONS, { value: dataType, label: getDataTypeLabel(dataType) }];
  }, [dataType]);

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-3.5">
      {/* Top Filter Bar */}
      <div className="relative z-10 flex shrink-0 flex-wrap items-center gap-2 rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
          <Filter className="h-3.5 w-3.5" />
          图谱筛选
        </span>

        <Select
          size="sm"
          ariaLabel="按资产筛选"
          value={assetId}
          onChange={setAssetId}
          options={assetOptions}
          className="w-[210px]"
        />

        <div className="inline-flex items-center">
          <Select
            size="sm"
            ariaLabel="按敏感类型筛选"
            value={dataType}
            onChange={setDataType}
            options={dataTypeList}
            className="w-[152px]"
          />
          <TermTooltip termKey="reverse_trace" />
        </div>

        <Select
          size="sm"
          ariaLabel="按严重度筛选"
          value={severity}
          onChange={setSeverity}
          options={SEVERITY_OPTIONS}
          className="w-[144px]"
        />

        <div className="inline-flex items-center">
          <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-xs text-slate-700 select-none hover:border-slate-300 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:border-slate-600">
            <Checkbox
              checked={shadowOnly}
              onChange={(e) => setShadowOnly(e.target.checked)}
            />
            仅看影子
          </label>
          <TermTooltip termKey="shadow_api" />
        </div>

        <Select
          size="sm"
          ariaLabel="图谱风险范围"
          value={includeHistory ? "all" : "active"}
          onChange={(value) => setIncludeHistory(value === "all")}
          options={[
            { value: "active", label: "待处置风险" },
            { value: "all", label: "全部风险状态" },
          ]}
          className="w-[138px]"
        />

        <div className="ml-auto flex items-center gap-2">
          <span className="hidden text-xs text-slate-500 sm:inline dark:text-slate-400">
            {graph.nodes.length} 节点 · {graph.edges.length} 关联
          </span>
          <button
            type="button"
            onClick={() => void fetchGraph()}
            disabled={loading}
            className="inline-flex h-8 items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            刷新
          </button>
          <button
            type="button"
            onClick={resetFilters}
            className="inline-flex h-8 items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            重置
          </button>
        </div>
      </div>

      {error && (
        <div className="flex shrink-0 items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Main Split: 5-Layer Canvas + Right Detail Panel */}
      <div className="flex min-h-0 flex-1 flex-col gap-4 lg:flex-row">
        <div
          className="relative min-h-[360px] min-w-0 flex-1 overflow-auto rounded-xl border border-slate-200 bg-slate-50 lg:h-full lg:min-h-0 dark:border-slate-800 dark:bg-slate-950"
          onClick={() => setSelectedId(null)}
        >
          {loading && graph.nodes.length === 0 ? (
            <div className="flex h-full min-h-[320px] items-center justify-center text-sm text-slate-500 dark:text-slate-400">
              正在加载暴露面与数据血缘图谱...
            </div>
          ) : graph.nodes.length === 0 ? (
            <div className="flex h-full min-h-[320px] flex-col items-center justify-center gap-2 text-sm text-slate-500 dark:text-slate-400">
              <span>当前筛选条件下暂无图谱节点</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  resetFilters();
                }}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                清除筛选条件
              </button>
            </div>
          ) : (
            <div
              className="relative"
              style={{ width: canvasWidth, height: canvasHeight }}
            >
              {/* Column Headers */}
              {COLUMNS.map((col, idx) => (
                <div
                  key={col.type}
                  style={{ left: idx * COL_STEP + PAD_X, top: 14, width: NODE_W }}
                  className="pointer-events-none absolute flex items-center justify-between rounded-md border border-slate-200/80 bg-white/90 px-2.5 py-1 text-[11px] font-semibold shadow-sm dark:border-slate-800 dark:bg-slate-900/90"
                >
                  <span className={`inline-flex items-center ${col.accent}`}>
                    <span>{col.title}</span>
                    {col.type === "sensitive_field" && (
                      <TermTooltip termKey="sensitivity_level" className="pointer-events-auto" />
                    )}
                    {col.type === "fact" && (
                      <TermTooltip termKey="risk_fact" className="pointer-events-auto" />
                    )}
                  </span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                    {columnCounts[col.type]}
                  </span>
                </div>
              ))}

              {/* SVG Edges */}
              <svg
                width={canvasWidth}
                height={canvasHeight}
                className="pointer-events-none absolute inset-0"
              >
                {graph.edges.map((edge) => {
                  const s = positions.get(edge.source);
                  const t = positions.get(edge.target);
                  if (!s || !t) return null;
                  const x1 = s.x + NODE_W;
                  const y1 = s.y + NODE_H / 2;
                  const x2 = t.x;
                  const y2 = t.y + NODE_H / 2;
                  const dx = Math.max(40, (x2 - x1) * 0.45);
                  const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
                  const active = !highlightEdges || highlightEdges.has(edge.id);
                  const stroke = RELATION_COLOR[edge.relation] ?? "#64748b";
                  return (
                    <path
                      key={edge.id}
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={highlightEdges && active ? 2.2 : 1.4}
                      opacity={active ? (highlightEdges ? 0.95 : 0.55) : 0.12}
                    />
                  );
                })}
              </svg>

              {/* Node Cards */}
              {graph.nodes.map((node) => {
                const pos = positions.get(node.id);
                if (!pos) return null;
                const isSelected = selectedId === node.id;
                const isDimmed = Boolean(highlightNodes && !highlightNodes.has(node.id));
                const displayLabel =
                  node.nodeType === "sensitive_field"
                    ? getDataTypeLabel(node.label)
                    : node.label;

                return (
                  <button
                    key={node.id}
                    type="button"
                    style={{ left: pos.x, top: pos.y, width: NODE_W, height: NODE_H }}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedId((prev) => (prev === node.id ? null : node.id));
                    }}
                    className={`absolute flex flex-col justify-between rounded-lg border px-2.5 py-1.5 text-left transition-opacity ${
                      isSelected
                        ? "border-cyan-500 bg-cyan-50/90 ring-2 ring-cyan-500/30 dark:border-cyan-500 dark:bg-cyan-950/60"
                        : "border-slate-200 bg-white hover:border-slate-400 dark:border-slate-700 dark:bg-slate-900 dark:hover:border-slate-500"
                    } ${isDimmed ? "opacity-25" : "opacity-100"} shadow-sm`}
                  >
                    <div className="flex items-center gap-1.5">
                      {nodeTypeIcon(node.nodeType)}
                      <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {displayLabel}
                      </span>
                    </div>
                    <div className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                      {node.subtitle}
                    </div>
                    <div className="flex items-center gap-1 overflow-hidden">
                      {node.isShadow && (
                        <span className="rounded border border-amber-300 bg-amber-100 px-1 text-[9px] font-medium text-amber-800 dark:border-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          影子
                        </span>
                      )}
                      {node.severity && (
                        <span
                          className={`rounded border px-1 text-[9px] font-medium ${
                            SEVERITY_BADGE_CLASS[node.severity] ??
                            "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
                          }`}
                        >
                          {SEVERITY_LABEL[node.severity] ?? node.severity}
                        </span>
                      )}
                      {node.level && (
                        <span
                          className={`rounded border px-1 text-[9px] font-medium ${
                            LEVEL_BADGE_CLASS[node.level] ??
                            "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
                          }`}
                        >
                          {node.level}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Detail Panel */}
        <aside className="flex w-full shrink-0 flex-col rounded-xl border border-slate-200 bg-white p-4 shadow-sm lg:h-full lg:min-h-0 lg:w-80 lg:overflow-y-auto xl:w-[340px] dark:border-slate-800 dark:bg-slate-900">
          {!selectedNode ? (
            <div className="flex min-h-[200px] flex-1 flex-col items-center justify-center gap-2 text-center text-xs text-slate-500 dark:text-slate-400">
              <Sparkles className="h-5 w-5 text-slate-400 dark:text-slate-500" />
              <p className="font-medium text-slate-700 dark:text-slate-200">点击任意图谱节点查看详情</p>
              <p>选中节点后自动高亮全部上下游血缘链路，点击空白处恢复全局视图。</p>
            </div>
          ) : (
            <div className="flex flex-col gap-3 text-xs">
              <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {nodeTypeIcon(selectedNode.nodeType)}
                    <span>
                      {COLUMNS.find((c) => c.type === selectedNode.nodeType)?.title ??
                        selectedNode.nodeType}
                    </span>
                  </div>
                  <h3 className="mt-1 break-all text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {selectedNode.nodeType === "sensitive_field"
                      ? getDataTypeLabel(selectedNode.label)
                      : selectedNode.label}
                  </h3>
                  <p className="mt-0.5 break-all text-[11px] text-slate-500 dark:text-slate-400">
                    {selectedNode.subtitle}
                  </p>
                </div>
                <button
                  type="button"
                  aria-label="关闭详情"
                  onClick={() => setSelectedId(null)}
                  className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Action Buttons */}
              <div className="flex flex-col gap-1.5">
                {selectedNode.nodeType === "fact" && onSelectFact && (
                  <button
                    type="button"
                    onClick={() =>
                      onSelectFact(String(selectedNode.meta.rawId ?? selectedNode.id.replace(/^fact:/, "")))
                    }
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 font-medium text-white hover:bg-rose-700"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    查看事实证据
                  </button>
                )}
                {selectedNode.nodeType === "asset" && onSelectAsset && (
                  <button
                    type="button"
                    onClick={() =>
                      onSelectAsset(String(selectedNode.meta.rawId ?? selectedNode.id.replace(/^asset:/, "")))
                    }
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    在资产台账中管理
                  </button>
                )}
                {selectedNode.nodeType === "sensitive_field" && (
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        const dt = String(selectedNode.meta.dataType ?? selectedNode.label);
                        setAssetId("");
                        setDataType(dt);
                      }}
                      className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-700"
                    >
                      <Database className="h-3.5 w-3.5" />
                      按此敏感类型全局反向溯源
                    </button>
                    <TermTooltip termKey="reverse_trace" />
                  </div>
                )}
              </div>

              {/* Metadata */}
              <div>
                <div className="mb-1.5 font-semibold text-slate-700 dark:text-slate-200">
                  属性元信息
                </div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-lg border border-slate-200 bg-slate-50 p-2 text-[11px] dark:border-slate-800 dark:bg-slate-950">
                  {Object.entries(selectedNode.meta)
                    .filter(([, v]) => v !== null && v !== undefined && v !== "")
                    .map(([k, v]) => (
                      <React.Fragment key={k}>
                        <dt className="text-slate-500 dark:text-slate-400">{k}</dt>
                        <dd className="break-all font-mono text-slate-800 dark:text-slate-200">
                          {String(v)}
                        </dd>
                      </React.Fragment>
                    ))}
                </dl>
              </div>

              {/* Upstream & Downstream Links */}
              {[
                { title: "上游来源", list: upstreamEdges, pick: "source" as const },
                { title: "下游关联", list: downstreamEdges, pick: "target" as const },
              ].map(({ title, list, pick }) => (
                <div key={title}>
                  <div className="mb-1.5 font-semibold text-slate-700 dark:text-slate-200">
                    {title} ({list.length})
                  </div>
                  {list.length === 0 ? (
                    <div className="text-[11px] text-slate-400 dark:text-slate-500">无</div>
                  ) : (
                    <div className="flex flex-col gap-1">
                      {list.map((edge) => {
                        const target = nodeMap.get(edge[pick]);
                        if (!target) return null;
                        return (
                          <button
                            key={edge.id}
                            type="button"
                            onClick={() => setSelectedId(target.id)}
                            className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1.5 text-left hover:border-cyan-400 hover:bg-cyan-50/50 dark:border-slate-800 dark:bg-slate-950 dark:hover:border-cyan-500 dark:hover:bg-cyan-950/40"
                          >
                            <span className="flex min-w-0 items-center gap-1.5">
                              {nodeTypeIcon(target.nodeType)}
                              <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                                {target.nodeType === "sensitive_field"
                                  ? getDataTypeLabel(target.label)
                                  : target.label}
                              </span>
                            </span>
                            <span className="shrink-0 text-[10px] text-slate-500 dark:text-slate-400">
                              {RELATION_LABEL[edge.relation] ?? edge.relation}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
