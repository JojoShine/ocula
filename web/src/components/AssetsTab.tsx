"use client";

import { samePageScope } from "@/lib/pagination";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  EyeOff,
  ChevronDown,
  Lock,
  Pencil,
  RefreshCw,
  Save,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { PacketStatus } from "@/lib/packet-coverage";
import { EndpointPackets } from "./EndpointPackets";
import { FieldReview } from "./FieldReview";
import { ApiRouting, MemberDetails } from "./ApiRouting";
import type { ApiMemberInfo } from "@/lib/api-routing";
import { MethodBadge } from "@/components/ui/MethodBadge";
import { Checkbox, Input } from "@/components/ui/Input";
import { Pagination, PageViewport } from "@/components/ui/Pagination";
import { healthEndpoint, resourceLabels, type ResourceKind } from "@/lib/endpoint-kind";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import {
  apiFetch,
  ASSET_STATUS_LABEL,
  AUTH_TYPE_LABEL,
  ENVIRONMENT_LABEL,
  EXPOSURE_LABEL,
  formatDateTime,
  formatRelativeTime,
  getDataTypeLabel,
  LEVEL_BADGE_CLASS,
  type AssetEnvironment,
  type AssetExposure,
  type AssetItemDTO,
  type AssetEndpointDTO,
  type AssetSensitiveFieldDTO,
  type PaginationMeta,
  type AssetsListResponse,
  type AssetStatus,
  type PatchAssetPayload,
} from "@/lib/ui-types";

export interface AssetsTabProps {
  initialAssetId?: string;
  reviewMode?: boolean;
  onReview?: () => void;
  onInspectInGraph?: (assetId: string) => void;
}

const packetLabels={ready:"有报文",logs:"仅日志",waiting:"等待采样",off:"未开启或未授权",related:"关联域名"};
const ASSET_STATUS_CLASS: Record<string, string> = {
  shadow:
    "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
  registered:
    "bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800",
  ignored:
    "bg-slate-100 text-slate-600 border-slate-300 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700",
};

const EXPOSURE_FILTER_OPTIONS: SelectOption<string>[] = [
  { value: "", label: "全部暴露面" },
  { value: "public", label: "公网暴露" },
  { value: "internal", label: "仅内网" },
  { value: "unknown", label: "未知暴露面" },
];

const ENV_OPTIONS: SelectOption<AssetEnvironment>[] = [
  { value: "prod", label: "生产 (prod)" },
  { value: "staging", label: "预发 (staging)" },
  { value: "internal", label: "内网 (internal)" },
  { value: "unknown", label: "未知 (unknown)" },
];

const EXPOSURE_OPTIONS: SelectOption<AssetExposure>[] = [
  { value: "public", label: "公网暴露 (public)" },
  { value: "internal", label: "仅内网 (internal)" },
  { value: "unknown", label: "未知 (unknown)" },
];

const ASSET_STATUS_OPTIONS: SelectOption<AssetStatus>[] = [
  { value: "shadow", label: "影子资产" },
  { value: "registered", label: "已纳管" },
  { value: "ignored", label: "已忽略" },
];

const DIRECTION_LABEL: Record<string, string> = {
  response_body: "响应体",
  response: "响应",
  request_body: "请求体",
  request: "请求",
  query: "请求参数",
  header: "请求头",
};

function getDirectionLabel(direction: string): string {
  return DIRECTION_LABEL[direction] ?? direction;
}

function fieldTags(fields:AssetSensitiveFieldDTO[]){
  const tags=new Map<string,AssetSensitiveFieldDTO[]>();
  for(const field of fields){
    const key=JSON.stringify([field.direction,field.dataType,field.level]);
    const group=tags.get(key)??[];
    group.push(field);
    tags.set(key,group);
  }
  return [...tags.values()];
}

export function AssetsTab({
  initialAssetId, reviewMode=false, onReview,
  onInspectInGraph,
}: AssetsTabProps) {
  const [assets, setAssets] = useState<AssetItemDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters & Pagination
  const [panel,setPanel]=useState<"edit"|"routing"|"">("");
  const [business,setBusiness]=useState("");
  const [usage,setUsage]=useState("business");
  const [path,setPath]=useState("");
  const [showList,setShowList]=useState(false);
  const [pendingOnly,setPendingOnly]=useState(false);
  const [search, setSearch] = useState("");
  const [shadowOnly, setShadowOnly] = useState(false);
  const [exposureFilter, setExposureFilter] = useState<string>("");
  const [resourceKind, setResourceKind] = useState<ResourceKind>("api");
  const [sensitiveOnly, setSensitiveOnly] = useState(false);
  const [endpointShadowOnly, setEndpointShadowOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [showCoverage,setShowCoverage]=useState(false);
  const [packetFilter,setPacketFilter]=useState<keyof typeof packetLabels|"">("");
  const [mismatch,setMismatch]=useState(false);
  const [endpointPage, setEndpointPage] = useState(1);
  const [endpointPageSize, setEndpointPageSize] = useState(10);

  // Selection & Edit form
  const [selectedId, setSelectedId] = useState<string | null>(
    initialAssetId ?? null
  );
  const [editServiceName, setEditServiceName] = useState("");
  const [editOwner, setEditOwner] = useState("");
  const [editEnv, setEditEnv] = useState<AssetEnvironment>("unknown");
  const [editExposure, setEditExposure] = useState<AssetExposure>("unknown");
  const [editStatus, setEditStatus] = useState<AssetStatus>("shadow");
  const [editScanTargetUrl, setEditScanTargetUrl] = useState("");
  const [saving, setSaving] = useState(false);
  const [togglingEpId, setTogglingEpId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const listRequest = React.useRef<AbortController | null>(null);
  const loadAssets = useCallback(async () => {
    listRequest.current?.abort();
    const controller = new AbortController();
    listRequest.current = controller;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ view: "summary" });
      params.set("page", String(page));
      params.set("pageSize", String(pageSize));
      if (search.trim()) params.set("search", search.trim());
      if (reviewMode && pendingOnly) params.set("pending","1");
      if (shadowOnly) params.set("status", "shadow");
      if (exposureFilter) params.set("exposure", exposureFilter);
      const qs = params.toString();
      const res = await apiFetch<AssetsListResponse>(
        `/api/v1/assets?${qs}`, {signal: controller.signal}
      );
      if (controller.signal.aborted) return;
      setAssets(res.assets);
      const nextTotal = res.pagination?.total ?? res.total ?? res.assets.length;
      const nextTotalPages =
        res.pagination?.totalPages ??
        res.totalPages ??
        Math.max(1, Math.ceil(nextTotal / pageSize));
      setTotal(nextTotal);
      setTotalPages(nextTotalPages);
      if (page > nextTotalPages) {
        setPage(nextTotalPages);
      }
      setSelectedId((prev) => {
        if (prev && res.assets.some((a) => a.id === prev)) return prev;
        if (initialAssetId && res.assets.some((a) => a.id === initialAssetId)) {
          return initialAssetId;
        }
        return null;
      });
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : "加载资产台账失败");
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [reviewMode,pendingOnly,search, shadowOnly, exposureFilter, page, pageSize, initialAssetId]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadAssets();
    }, search.trim() ? 180 : 0);
    return () => { window.clearTimeout(timer); listRequest.current?.abort(); };
  }, [loadAssets, search]);

  const selectedAsset = useMemo(
    () => assets.find((a) => a.id === selectedId) ?? null,
    [assets, selectedId]
  );

  useEffect(() => {
    setPanel("");setUsage("business");setPath("");setBusiness("");setEndpointShadowOnly(false);
    setEndpointPage(1);
    setMismatch(false);
    setPacketFilter("");
    setShowCoverage(false);
    setResourceKind("api");
    setSensitiveOnly(false);
  }, [selectedId]);

  useEffect(() => {
    if (!selectedAsset) return;
    setEditServiceName(selectedAsset.serviceName ?? "");
    setEditOwner(selectedAsset.owner ?? "");
    setEditEnv((selectedAsset.environment as AssetEnvironment) || "unknown");
    setEditExposure((selectedAsset.exposure as AssetExposure) || "unknown");
    setEditStatus((selectedAsset.status as AssetStatus) || "shadow");
    setEditScanTargetUrl(selectedAsset.scanTargetUrl ?? "");
    setFeedback(null);
  }, [selectedAsset]);

  const patchAsset = async (
    assetId: string,
    payload: PatchAssetPayload,
    successText: string
  ) => {
    setSaving(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/v1/assets/${assetId}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      await loadAssets();
      setFeedback({ type: "success", text: successText });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof Error ? err.message : "更新资产失败",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleSaveAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAsset) return;
    await patchAsset(
      selectedAsset.id,
      {
        serviceName: editServiceName.trim() || null,
        owner: editOwner.trim() || null,
        environment: editEnv,
        exposure: editExposure,
        status: editStatus,
      },
      "资产归属与暴露面属性已保存"
    );
  };

  const handleQuickClaim = async (asset: AssetItemDTO) => {
    await patchAsset(
      asset.id,
      {
        status: "registered",
        owner: asset.owner || editOwner.trim() || "security-admin",
      },
      `已认领「${asset.serviceName || asset.host}」并清除其影子接口标记`
    );
  };

  const handleToggleScanAuthorized = async (asset: AssetItemDTO) => {
    const nextAuthorized = !asset.scanAuthorized;
    await patchAsset(
      asset.id,
      { scanAuthorized: nextAuthorized },
      nextAuthorized
        ? `已授权「${asset.serviceName || asset.host}」参与受控主动自查`
        : `已取消「${asset.serviceName || asset.host}」的主动自查授权`
    );
  };

  const handleSaveScanTargetUrl = async () => {
    if (!selectedAsset) return;
    await patchAsset(
      selectedAsset.id,
      { scanTargetUrl: editScanTargetUrl.trim() || null },
      editScanTargetUrl.trim()
        ? "已保存主动自查覆盖探测入口地址"
        : "已清除覆盖地址，将使用默认资产 host 探测"
    );
  };

  const handleToggleEndpointShadow = async (
    epId: string,
    currentShadow: boolean
  ) => {
    setTogglingEpId(epId);
    setFeedback(null);
    try {
      await apiFetch(`/api/v1/endpoints/${epId}`, {
        method: "PATCH",
        body: JSON.stringify({ isShadow: !currentShadow,logical:true }),
      });
      await loadAssets();
      setFeedback({
        type: "success",
        text: currentShadow ? "已将该接口转为已纳管接口" : "已重新标记为影子接口",
      });
    } catch (err) {
      setFeedback({
        type: "error",
        text: err instanceof Error ? err.message : "更新接口状态失败",
      });
    } finally {
      setTogglingEpId(null);
    }
  };

  type ResourcePage = {
    pagination: PaginationMeta;
    differences?:number;
    businesses?:{id:string;name:string}[];
    riskCount?:number;
    coverage?:Record<keyof typeof packetLabels|"total",number>;
    rows: ({packet?:PacketStatus;members?:ApiMemberInfo[];entries?:string[]} & Pick<AssetEndpointDTO, "id" | "method" | "normalizedPath" | "observedPort" | "authType" |
      "isShadow" | "hitCount" | "lastSeenAt" | "sensitiveFields" | "activeRiskFactsCount">)[];
  };
  const [packets,showPackets]=useState<Pick<AssetEndpointDTO,"id"|"method"|"normalizedPath">&{host?:string;packet?:PacketStatus}>();
  const [resources, setResources] = useState<{ key: string; data?: ResourcePage; error?: string }>();
  const resourceQuery = new URLSearchParams({
    ...(resourceKind==="api" && {business,usage,path:path.trim()}),
    ...(resourceKind==="api"&&showCoverage&&{packet:packetFilter}),
    mismatch:mismatch?"1":"0",sensitive: sensitiveOnly ? "1" : "0", view: "resources", assetId: selectedAsset?.id ?? "", kind: resourceKind, shadow: endpointShadowOnly ? "1" : "0",
    page: String(endpointPage), pageSize: String(endpointPageSize),
  }).toString();
  useEffect(() => {
    if (!selectedAsset || reviewMode) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      apiFetch<ResourcePage>("/api/v1/assets?" + resourceQuery, {signal: controller.signal})
        .then(data => {
          if (controller.signal.aborted) return;
          setResources({ key: resourceQuery, data });
          if (data.pagination.page !== endpointPage) setEndpointPage(data.pagination.page);
        })
        .catch(error => {
          if (!controller.signal.aborted) setResources({key: resourceQuery, error: error instanceof Error ? error.message : "读取接口失败"});
        });
    }, path.trim()?180:0);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [selectedAsset, resourceQuery, endpointPage,reviewMode,path]);

  const resourcePage = resources?.key === resourceQuery ? resources : undefined;
  const pagedEndpoints = resourcePage?.data?.rows ?? [];
  const sameAsset=resources && new URLSearchParams(resources.key).get("assetId")===selectedId;
  const overview=sameAsset&&!resourcePage?.error?resources?.data:undefined;
  const coverage=showCoverage?overview?.coverage:undefined;
  const businessOptions=[{value:"",label:"全部业务系统"},...(overview?.businesses??[]).map(b=>({value:b.id,label:b.name}))];
  const endpointTotal = resources && samePageScope(resources.key, resourceQuery) ? resources.data?.pagination.total ?? 0 : 0;

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-4 lg:flex-row">
      {/* Left Column: Asset Inventory List */}
      {selectedAsset&&<button type="button" className="flex shrink-0 items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs dark:border-slate-700 lg:hidden"
        aria-expanded={showList} onClick={()=>setShowList(v=>!v)}>
        <span className="truncate">{selectedAsset.host}</span>
        <span className="flex shrink-0 items-center gap-1 text-cyan-700 dark:text-cyan-400">{showList?"收起列表":"切换资产"}<ChevronDown size={14}/></span>
      </button>}
      <section className={(showList||!selectedAsset?"flex":"hidden lg:flex")+" h-[420px] w-full shrink-0 flex-col rounded-xl border border-slate-200 bg-white shadow-sm lg:h-full lg:max-h-none lg:min-h-0 lg:w-[320px] xl:w-[350px] dark:border-slate-800 dark:bg-slate-900"}>
        <div className="relative z-10 shrink-0 space-y-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              服务资产列表 ({total})
            </h2>
            <button
              type="button"
              onClick={() => void loadAssets()}
              className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
              title="刷新列表"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
            </button>
          </div>

          {/* Search */}
          <Input
            size="sm"
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="搜索服务资产、域名或 IP…"
            leftIcon={<Search className="h-3.5 w-3.5" />}
          />

          <p className="text-xs text-slate-500 dark:text-slate-400">{reviewMode?"选择资产，核实字段识别结果。":"按域名或 IP 归集。查找具体接口请用接口路径搜索。"}</p>

          {reviewMode&&<label className="flex items-center gap-2 text-xs">
            <Checkbox checked={pendingOnly} onChange={e=>{setPendingOnly(e.target.checked);setPage(1);}}/>仅看有待复核字段的资产
          </label>}
          {/* Filters */}
          <div className="flex items-center gap-2">
            <div className="inline-flex shrink-0 items-center">
              <button
                type="button"
                onClick={() => {
                  setShadowOnly((prev) => !prev);
                  setPage(1);
                }}
                className={`inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium transition-colors ${
                  shadowOnly
                    ? "border-amber-400 bg-amber-100 text-amber-900 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200"
                    : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
              >
                <EyeOff className="h-3.5 w-3.5" />
                <span>仅看影子</span>
              </button>
              <TermTooltip termKey="shadow_asset" />
            </div>

            <Select
              size="sm"
              value={exposureFilter}
              onChange={(v) => {
                setExposureFilter(v);
                setPage(1);
              }}
              options={EXPOSURE_FILTER_OPTIONS}
              ariaLabel="暴露面筛选"
              className="min-w-0 flex-1"
            />
          </div>
        </div>

        {/* Error */}
        {error && (
          <div className="m-4 flex items-center gap-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Asset Cards */}
        <div key={page+"-"+pageSize} className="min-h-0 flex-1 divide-y divide-slate-200 overflow-y-auto rounded-b-xl dark:divide-slate-800">
          {!loading && assets.length === 0 ? (
            <div className="px-4 py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              未匹配到符合条件的 API 服务资产
            </div>
          ) : (
            assets.map((asset) => {
              const isSelected = asset.id === selectedId;
              return (
                <div
                  key={asset.id}
                  onClick={() => {setSelectedId(asset.id);setShowList(false);}}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedId(asset.id);setShowList(false);
                    }
                  }}
                  className={`cursor-pointer p-4 transition-colors ${
                    isSelected
                      ? "border-l-2 border-l-cyan-500 bg-cyan-50/80 dark:border-l-cyan-500 dark:bg-cyan-950/60"
                      : "hover:bg-slate-50 dark:hover:bg-slate-800/50"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <Server className="h-3.5 w-3.5 shrink-0 text-cyan-600 dark:text-cyan-400" />
                        <span className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {asset.serviceName || asset.host}
                        </span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                        {asset.host}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                        ASSET_STATUS_CLASS[asset.status] ??
                        ASSET_STATUS_CLASS.ignored
                      }`}
                    >
                      {ASSET_STATUS_LABEL[asset.status] ?? asset.status}
                    </span>
                  </div>

                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                      {ENVIRONMENT_LABEL[asset.environment] ?? asset.environment}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-medium ${
                        asset.exposure === "public"
                          ? "bg-rose-100 text-rose-700 dark:bg-rose-950/70 dark:text-rose-300"
                          : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                      }`}
                    >
                      {EXPOSURE_LABEL[asset.exposure] ?? asset.exposure}
                    </span>
                    {asset.owner && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        负责人: {asset.owner}
                      </span>
                    )}
                    {asset.scanAuthorized && (
                      <span className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-1.5 py-0.5 font-medium text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300">
                        <ScanSearch className="h-3 w-3" />
                        已授权自查
                      </span>
                    )}
                  </div>

                  <div className="mt-2.5 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <div className="flex items-center gap-3 tabular-nums">
                      <span>{asset.hostType === "ip" ? "IP 地址" : "域名"}</span>
                      <span>业务接口 {asset.endpointsCount}</span>
                      {!!asset.resourceCounts?.health&&<span>健康检查 {asset.resourceCounts.health}</span>}
                      {!!asset.pendingFields&&<span className="font-medium text-amber-700 dark:text-amber-400">待复核 {asset.pendingFields}</span>}
                      {asset.shadowEndpointsCount > 0 && (
                        <span className="font-semibold text-amber-600 dark:text-amber-400">
                          影子 {asset.shadowEndpointsCount}
                        </span>
                      )}
                      {asset.activeRiskFactsCount > 0 && (
                        <span className="font-semibold text-rose-600 dark:text-rose-400">
                          事实 {asset.activeRiskFactsCount}
                        </span>
                      )}
                    </div>

                    {asset.status === "shadow" && (
                      <button
                        type="button"
                        disabled={saving}
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleQuickClaim(asset);
                        }}
                        className="rounded-md bg-emerald-600 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-700 dark:bg-emerald-500 dark:text-slate-950 dark:hover:bg-emerald-400"
                      >
                        一键认领
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
        <Pagination label="资产分页"
          compact
          page={page}
          pageSize={pageSize}
          total={total}
          totalPages={totalPages}
          onPageChange={setPage}
          onPageSizeChange={(n) => {
            setPageSize(n);
            setPage(1);
          }}
          className="px-3"
        />
      </section>

      {/* Right Column: Selected Asset Metadata + Endpoints */}
      <section className="flex min-w-0 flex-1 flex-col gap-4 lg:h-full lg:min-h-0 lg:overflow-y-auto lg:pr-1">
        {!selectedAsset ? (
          <div className="flex min-h-[240px] flex-1 items-center justify-center rounded-xl border border-dashed border-slate-300 bg-white text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
            {reviewMode?"请选择有待复核字段的资产，或调整筛选条件。":"请在左侧选择一个服务资产查看 API 接口列表"}
          </div>
        ) : reviewMode ? (
          <FieldReview key={selectedAsset.id} assetId={selectedAsset.id} host={selectedAsset.host}
            pending={!!selectedAsset.pendingFields} refresh={()=>void loadAssets()}/>
        ) : (
          <div className="flex shrink-0 flex-col gap-4">
            {/* Asset Header & Inline Governance Form */}
            <div className="relative z-10 shrink-0 overflow-visible rounded-xl border border-slate-200 bg-white px-5 py-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="break-all text-base font-bold text-slate-900 dark:text-slate-100">
                      {selectedAsset.serviceName || selectedAsset.host}
                    </h3>
                    <span
                      className={`rounded border px-2 py-0.5 text-xs font-semibold ${
                        ASSET_STATUS_CLASS[selectedAsset.status] ??
                        ASSET_STATUS_CLASS.ignored
                      }`}
                    >
                      {ASSET_STATUS_LABEL[selectedAsset.status] ??
                        selectedAsset.status}
                    </span>
                    {selectedAsset.status === "shadow" && (
                      <TermTooltip termKey="shadow_asset" className="ml-0" />
                    )}
                  </div>
                  <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                    {selectedAsset.serviceName&&selectedAsset.host+" · "}{selectedAsset.owner||"未指定责任人"} · 最近活跃{" "}
                    {formatRelativeTime(selectedAsset.lastSeenAt)}
                    {selectedAsset.lastScannedAt && (
                      <>
                        {" "}
                        · 最近自查{" "}
                        <span
                          title={formatDateTime(selectedAsset.lastScannedAt)}
                          className="text-cyan-700 dark:text-cyan-300"
                        >
                          {formatDateTime(selectedAsset.lastScannedAt)}
                        </span>
                      </>
                    )}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {selectedAsset.status === "shadow" && (
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void handleQuickClaim(selectedAsset)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-emerald-700 disabled:opacity-60 dark:bg-emerald-500 dark:text-slate-950 dark:hover:bg-emerald-400"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>一键认领归属</span>
                    </button>
                  )}
                  {!!selectedAsset.pendingFields&&onReview&&<button type="button" onClick={onReview}
                    className="rounded-lg bg-amber-500/10 px-3 py-2 text-xs font-medium text-amber-700 dark:text-amber-300">
                    待复核字段 {selectedAsset.pendingFields} →
                  </button>}
                  <button type="button" aria-expanded={panel==="edit"} onClick={()=>setPanel(panel==="edit"?"":"edit")}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-300 px-3 text-xs hover:border-cyan-500 dark:border-slate-700">
                    <Pencil size={14}/>{panel==="edit"?"收起编辑":"编辑资产"}
                  </button>
                  <Select size="sm" className="w-32" ariaLabel="更多操作" value="" placeholder="更多操作"
                    options={[{value:"routing",label:"API 入口与节点映射"},...(onInspectInGraph?[{value:"graph",label:"关联溯源"}]:[])]}
                    onChange={v=>v==="graph"?onInspectInGraph?.(selectedAsset.id):setPanel("routing")}/>
                </div>
              </div>

              {coverage&&resourceKind==="api"&&
                <div className="flex flex-wrap items-center mt-3 gap-x-5 gap-y-2 border-t border-slate-200 pt-3 text-xs tabular-nums dark:border-slate-800 text-slate-500 dark:text-slate-400" aria-busy={!resourcePage}>
                  <span className="inline-flex items-center gap-1">API 数量<TermTooltip termKey="path_normalize" iconSize={12}/> <strong className="ml-1 text-base text-slate-900 dark:text-slate-100">{coverage.total}</strong></span>
                  <span title="有待处置风险的接口数，同一接口只计一次">风险接口 <strong className={"ml-1 text-base "+(overview?.riskCount?"text-rose-600 dark:text-rose-400":"text-slate-900 dark:text-slate-100")}>{overview?.riskCount??"—"}</strong></span>
                  <span>报文覆盖率 <strong className="ml-1 text-base text-cyan-700 dark:text-cyan-400">{coverage.total?(100*coverage.ready/coverage.total).toFixed(1)+"%":"—"}</strong> （{coverage.ready} / {coverage.total}）</span>
                </div>
              }
              {feedback && (
                <div
                  className={`mt-4 flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
                    feedback.type === "success"
                      ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                      : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
                  }`}
                >
                  {feedback.type === "success" ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                  )}
                  <span>{feedback.text}</span>
                </div>
              )}

              {panel==="edit"&&<>
              <form
                onSubmit={handleSaveAsset}
                className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5"
              >
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    服务名称
                  </label>
                  <Input
                    size="sm"
                    type="text"
                    value={editServiceName}
                    onChange={(e) => setEditServiceName(e.target.value)}
                    placeholder="如：用户中心 API"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    责任人
                  </label>
                  <Input
                    size="sm"
                    type="text"
                    value={editOwner}
                    onChange={(e) => setEditOwner(e.target.value)}
                    placeholder="如：alice / 支付团队"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    部署环境
                  </label>
                  <Select<AssetEnvironment>
                    size="sm"
                    value={editEnv}
                    onChange={setEditEnv}
                    options={ENV_OPTIONS}
                    ariaLabel="部署环境"
                    className="w-full"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    暴露面
                  </label>
                  <Select<AssetExposure>
                    size="sm"
                    value={editExposure}
                    onChange={setEditExposure}
                    options={EXPOSURE_OPTIONS}
                    ariaLabel="暴露面"
                    className="w-full"
                  />
                </div>

                <div className="sm:col-span-2 xl:col-span-1">
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    纳管状态
                  </label>
                  <div className="flex items-center gap-1.5">
                    <Select<AssetStatus>
                      size="sm"
                      value={editStatus}
                      onChange={setEditStatus}
                      options={ASSET_STATUS_OPTIONS}
                      ariaLabel="纳管状态"
                      className="min-w-0 flex-1"
                    />
                    <button
                      type="submit"
                      disabled={saving}
                      title="保存更改"
                      className="inline-flex h-8 shrink-0 items-center gap-1 rounded-lg bg-cyan-600 px-3 text-xs font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 disabled:opacity-60 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                    >
                      <Save className="h-3.5 w-3.5" />
                      <span>保存</span>
                    </button>
                  </div>
                </div>
              </form>

              {/* Active Scan Whitelist & Target URL Override */}
              <div className="mt-4 flex flex-col gap-3 rounded-lg border border-slate-200 bg-slate-50/80 p-3.5 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={selectedAsset.scanAuthorized}
                    disabled={saving}
                    onClick={() => void handleToggleScanAuthorized(selectedAsset)}
                    className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border-2 border-transparent transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500/30 disabled:opacity-60 ${
                      selectedAsset.scanAuthorized
                        ? "bg-emerald-600 dark:bg-emerald-500"
                        : "bg-slate-300 dark:bg-slate-700"
                    }`}
                  >
                    <span
                      className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                        selectedAsset.scanAuthorized ? "translate-x-4" : "translate-x-0"
                      }`}
                    />
                  </button>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      允许主动自查
                    </span>
                    <TermTooltip termKey="scan_authorized" iconSize={12} className="ml-0" />
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${
                        selectedAsset.scanAuthorized
                          ? "border-emerald-300 bg-emerald-100 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300"
                          : "border-slate-300 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400"
                      }`}
                    >
                      {selectedAsset.scanAuthorized ? "已授权自查" : "未授权"}
                    </span>
                  </div>
                  {selectedAsset.lastScannedAt && (
                    <span className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                      <Clock className="h-3 w-3 text-cyan-600 dark:text-cyan-400" />
                      最近自查 {formatDateTime(selectedAsset.lastScannedAt)}
                    </span>
                  )}
                </div>

                <div className="flex min-w-0 flex-1 items-center gap-2 sm:max-w-md">
                  <Input
                    size="sm"
                    type="url"
                    value={editScanTargetUrl}
                    onChange={(e) => setEditScanTargetUrl(e.target.value)}
                    placeholder="可选，覆盖默认 host，如 http://127.0.0.1:18090"
                    containerClassName="min-w-0 flex-1"
                  />
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveScanTargetUrl()}
                    className="inline-flex h-8 shrink-0 items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 text-xs font-semibold text-slate-700 transition-colors hover:border-cyan-400 hover:text-cyan-700 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:text-cyan-300"
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>保存地址</span>
                  </button>
                </div>
              </div>
              </>}
            </div>
            {panel==="routing"&&<ApiRouting key={selectedAsset.id} id={selectedAsset.id} host={selectedAsset.host}
              onClose={()=>setPanel("")}
              onSave={()=>{setEndpointPage(1);setMismatch(false);setFeedback({type:"success",text:"已更新 API 映射"});void loadAssets();}}/>}
            {/* Endpoints List under Asset */}
            <div className="shrink-0 rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
                <Select<ResourceKind> ariaLabel="资源类别" size="sm" className="min-w-0 flex-1 sm:w-44 sm:flex-none" value={resourceKind}
                  onChange={kind => { setResourceKind(kind); setUsage("business"); setBusiness(""); setPath(""); setPacketFilter(""); setEndpointPage(1); setEndpointShadowOnly(false); setSensitiveOnly(false); }}
                  options={(Object.keys(resourceLabels) as ResourceKind[]).map(value => {
                    const count = (selectedAsset.resourceCounts?.[value] ?? 0)+(value==="api"?(selectedAsset.resourceCounts?.health??0):0);
                    return { value, label: resourceLabels[value] + " (" + count + ")" };
                  })}/>
                {resourceKind==="api"&&<>
                  <Select size="sm" ariaLabel="接口类型" className="min-w-0 flex-1 sm:w-36 sm:flex-none" value={usage}
                    options={[{value:"business",label:"业务接口 ("+selectedAsset.endpointsCount+")"},
                      {value:"health",label:"健康检查 ("+(selectedAsset.resourceCounts?.health??0)+")"},{value:"all",label:"全部接口"}]}
                    onChange={value=>{setUsage(value);setBusiness("");setPacketFilter("");setEndpointPage(1);}}/>
                  <Select size="sm" ariaLabel="业务系统筛选" className="min-w-0 flex-1 sm:w-44 sm:flex-none" value={business} options={businessOptions}
                    onChange={value=>{setBusiness(value);setPacketFilter("");setEndpointPage(1);}}/>
                  <Input type="search" aria-label="搜索接口路径" placeholder="搜索接口路径，如 /auth/login" size="sm" maxLength={1024}
                    leftIcon={<Search size={15}/>} containerClassName="min-w-0 basis-full sm:min-w-56 sm:flex-1 sm:basis-56" value={path}
                    onChange={e=>{setPath(e.target.value);setEndpointPage(1);}}/>
                </>}
              </div>
              {resourceKind==="api"&&<div className="flex flex-wrap items-center gap-x-5 gap-y-2 px-5 pt-3 text-xs">
                <button type="button" aria-expanded={showCoverage}
                  className="font-medium text-cyan-700 hover:underline dark:text-cyan-400"
                  onClick={()=>{setShowCoverage(!showCoverage);setPacketFilter("");if(packetFilter)setEndpointPage(1);}}>
                  {showCoverage?"收起报文覆盖":"查看报文覆盖"}
                </button>
                {(overview?.differences!==undefined || mismatch) && <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={mismatch} onChange={e=>{setMismatch(e.target.checked);setEndpointPage(1);}}/>
                  鉴权识别差异 ({overview?.differences??"…"})
                </label>}
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                  <Checkbox checked={sensitiveOnly} onChange={e => { setSensitiveOnly(e.target.checked); setEndpointPage(1); }} />
                  仅看敏感数据流转
                </label>
                <div className="inline-flex items-center">
                  <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                    <Checkbox
                      checked={endpointShadowOnly}
                      onChange={(e) => {
                        setEndpointShadowOnly(e.target.checked);
                        setEndpointPage(1);
                      }}
                    />
                    <span>仅显示影子接口 ({selectedAsset.shadowEndpointsCount})</span>
                  </label>
                  <TermTooltip termKey="shadow_api" />
                </div>
              </div>}

              {sensitiveOnly && <p className="px-5 pt-3 text-xs text-slate-500 dark:text-slate-400">
                字段命中表示观察到敏感数据流转，不能单独证明越权或泄露。
              </p>}
              {coverage && resourceKind==="api" && <div className="space-y-2 border-b border-slate-200 px-5 py-4 text-xs dark:border-slate-800">
                <div className="flex flex-wrap gap-2">
                  {(["","ready","logs","waiting","off","related"] as const).map(key=>
                    key==="related"&&!coverage.related&&key!==packetFilter?null:
                    <button key={key} type="button" aria-pressed={packetFilter===key}
                      className="rounded-lg border border-slate-200 px-2.5 py-1.5 tabular-nums aria-pressed:border-cyan-500 aria-pressed:text-cyan-700 dark:border-slate-700 dark:aria-pressed:text-cyan-400"
                      onClick={()=>{setPacketFilter(key);setEndpointPage(1);}}>
                      {key?packetLabels[key]+" "+coverage[key]:"全部"}
                    </button>)}
                </div>
                {coverage.related>0&&<p className="leading-5 text-slate-500 dark:text-slate-400">关联域名按节点、监听端口、方法和路径匹配。域名下的报文单独查看，不计入当前 IP 的覆盖率。</p>}
              </div>}
              {resourceKind !== "api" && <p className="px-5 pt-3 text-xs text-slate-500 dark:text-slate-400">
                {resourceKind === "missing" ? "仅记录到 404 或 410 响应，收到其他状态后会重新分类。" : "此类资源单独统计，保留风险检测和历史证据。"}
              </p>}
              <PageViewport page={endpointPage} pageSize={endpointPageSize} total={endpointTotal}>
                {!resourcePage?.data ? (
                <div role="status" className="px-5 py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                  {resourcePage?.error ?? "正在读取资源…"}
                </div>
              ) : endpointTotal === 0 ? (
                <div className="px-5 py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                  该筛选条件下暂无记录
                  {resourceKind==="api"&&<button className="ml-2 text-cyan-700 dark:text-cyan-400" onClick={()=>{
                    setUsage("business");setPath("");setBusiness("");setMismatch(false);setSensitiveOnly(false);setEndpointShadowOnly(false);setPacketFilter("");setEndpointPage(1);
                  }}>清除筛选</button>}
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {pagedEndpoints.map((ep) => {
                    const isUnauth = ep.authType === "none";
                    return (
                      <div
                        key={ep.id}
                        className="p-4 transition-colors hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <MethodBadge method={ep.method} />
                              <button type="button" onClick={()=>showPackets(ep)} aria-haspopup="dialog"
                                className="break-all text-left font-mono text-sm font-medium text-slate-900 hover:text-cyan-600 hover:underline dark:text-slate-100 dark:hover:text-cyan-400">
                                {ep.normalizedPath}
                              </button>
                              <span className="text-xs text-slate-500 dark:text-slate-400">
                                {ep.entries?.length ? ep.entries.join(" / ") : ep.observedPort ? `观测端口 ${ep.observedPort}` :
                                  ep.packet?.proxy ? (ep.packet.proxy.observed?"已观测后端 ":"反代配置 ")+ep.packet.proxy.port : "入口未显式指定端口"}
                              </span>
                              {resourceKind === "api" && ep.isShadow && (
                                <span className="inline-flex items-center">
                                  <span className="rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:border-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                                    影子接口
                                  </span>
                                  <TermTooltip termKey="shadow_api" iconSize={12} />
                                </span>
                              )}
                            </div>

                            {/* Auth + Stats */}
                            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
                              <span className="inline-flex items-center">
                                <span
                                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${
                                    isUnauth
                                      ? "border-rose-300 bg-rose-100 text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300"
                                      : "border-slate-200 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                                  }`}
                                >
                                  <Lock className="h-3 w-3" />
                                  <span>
                                    {AUTH_TYPE_LABEL[ep.authType] ?? ep.authType}
                                  </span>
                                </span>
                                {isUnauth && <TermTooltip termKey="auth_none" iconSize={12} />}
                              </span>

                              <span
                                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold tabular-nums ${
                                  ep.activeRiskFactsCount > 0
                                    ? "border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-300"
                                    : "border-slate-200 bg-slate-50 text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400"
                                }`}
                              >
                                <ShieldAlert className="h-3 w-3" />
                                <span>活跃事实 {ep.activeRiskFactsCount}</span>
                              </span>

                              <button type="button" aria-haspopup="dialog" onClick={()=>showPackets(ep)}
                                className="rounded border border-cyan-300 px-2 py-1 text-xs font-medium text-cyan-700 hover:bg-cyan-50 dark:border-cyan-900 dark:text-cyan-300 dark:hover:bg-cyan-950">
                                {ep.packet&&ep.packet.status!=="ready"?"查看记录":"查看报文"}
                              </button>
                              <span className="text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                                {healthEndpoint(ep)?"健康检查 · ":""}累计命中 {ep.hitCount} 次 · 最近{" "}
                                {formatRelativeTime(ep.lastSeenAt)}
                              </span>
                            </div>

                            {ep.packet&&<div className="mt-3 flex flex-wrap items-center gap-2 text-xs leading-5">
                              <span className={ep.packet.status==="ready"?"font-semibold text-emerald-700 dark:text-emerald-400":"font-medium text-slate-700 dark:text-slate-300"}>
                                {packetLabels[ep.packet.status]}
                              </span>
                              {ep.packet.status!=="ready"&&<span className="text-slate-500 dark:text-slate-400">{ep.packet.reason}</span>}
                              {ep.packet.related&&<button type="button" aria-haspopup="dialog" className="break-all text-cyan-700 hover:underline dark:text-cyan-400"
                                onClick={()=>{const link=ep.packet?.related;if(link)showPackets({...link,method:ep.method,normalizedPath:ep.normalizedPath});}}>
                                查看关联域名 {ep.packet.related.host} →
                              </button>}
                            </div>}
                            {ep.members && <MemberDetails members={ep.members} entries={ep.entries??[]}/>}
                            {/* Sensitive Fields Tags */}
                            {ep.sensitiveFields.length > 0 && (
                              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                                {fieldTags(ep.sensitiveFields).map(([sf,...rest]) => (
                                  <span
                                    key={sf.id}
                                    title={[sf,...rest].map(f=>`${getDirectionLabel(f.direction)} · ${f.jsonPath} · 单次最大 ${f.maxBatchCount} 条 · 命中 ${f.hitCount} 次`).join("\n")+
                                      (sf.dataType==="password" && sf.direction==="request_body"?" · 采集点观察到密码字段，链路加密状态需单独核实":"")}
                                    className={`inline-flex max-w-full flex-wrap items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${
                                      LEVEL_BADGE_CLASS[sf.level] ??
                                      LEVEL_BADGE_CLASS.L1
                                    }`}
                                  >
                                    <span className="font-bold">{sf.level}</span>
                                    <span>{sf.dataType === "password" && sf.direction === "request_body" ? "密码字段" : getDataTypeLabel(sf.dataType)}</span>
                                    <span className="font-mono text-[10px] opacity-80">
                                      ({getDirectionLabel(sf.direction)})
                                    </span>
                                    {!!rest.length && <span>{1+rest.length} 个字段</span>}
                                    {sensitiveOnly && [sf,...rest].map(f=><span key={f.id} className="basis-full break-all">{f.jsonPath} · 单次最多 {f.maxBatchCount} 条 · 命中 {f.hitCount} 次</span>)}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>

                          {resourceKind === "api" && <button
                            type="button"
                            disabled={togglingEpId === ep.id}
                            onClick={() =>
                              void handleToggleEndpointShadow(
                                ep.id,
                                ep.isShadow
                              )
                            }
                            className="shrink-0 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 transition-colors hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                          >
                            {togglingEpId === ep.id
                              ? "处理中..."
                              : ep.isShadow
                                ? "标记已纳管"
                                : "标为影子"}
                          </button>}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
              </PageViewport>
              <Pagination label={resourceKind === "api" ? "接口分页" : "资源分页"}
                compact
                page={endpointPage}
                pageSize={endpointPageSize}
                total={endpointTotal}
                onPageChange={setEndpointPage}
                onPageSizeChange={(n) => {
                  setEndpointPageSize(n);
                  setEndpointPage(1);
                }}
                className="px-3"
              />
            </div>
          </div>
        )}
      </section>
      {packets&&<EndpointPackets key={packets.id} endpoint={packets} close={()=>showPackets(undefined)}/>}
    </div>
  );
}

export default AssetsTab;
