"use client";

import { Fragment, useState } from "react";
import { Download, RefreshCw, ServerCog } from "lucide-react";
import { agentFilters as filters, nodeStatus, type NodeQuery, type NodeSummary } from "@/lib/agent-management";
import { desiredPolicy, moduleStatus, type CollectionPolicy } from "@/lib/agent-policy";
import { COLLECTION_STATUS, sourceStats } from "@/lib/agent-log-sources";
import { hostSnapshot } from "@/lib/host-metrics";
import { apiFetch, formatRelativeTime, type AgentNodeDTO } from "@/lib/ui-types";
import { DataTable } from "./ui/DataTable";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination } from "./ui/Pagination";
import { Checkbox, Input } from "./ui/Input";

const panel="min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";
const button="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-500 dark:border-slate-700";
const muted="mt-1 block text-xs font-normal text-slate-500 dark:text-slate-400";
export function AgentNodes({params,change,summary,agents,release,loading,refresh,manage,download,revoke,logs}:{
  params:NodeQuery;change:(next:NodeQuery)=>void;summary?:NodeSummary;
  agents:AgentNodeDTO[];release:string|null;loading:boolean;refresh:()=>void;
  logs:(id:string)=>void;manage:(id?:string,upgrade?:boolean)=>void;download:()=>void;revoke:(id:string)=>void;
}) {
  const [expanded,setExpanded]=useState("");
  const {filter,query,size} = params;
  const rows=agents.map(agent=>({agent,...nodeStatus(agent,release,summary?.at??Date.now())}));
  return <div className="space-y-4 text-sm tabular-nums">
    <div className="grid grid-cols-3 gap-3 xl:grid-cols-6">
      {filters.map(f=><button key={f} aria-pressed={filter===f} onClick={()=>change({...params,filter:f,page:1})}
        className={panel+" text-left transition hover:border-cyan-500 aria-pressed:border-cyan-500 aria-pressed:ring-1 aria-pressed:ring-cyan-500"}>
        <span className="text-xs text-slate-500 dark:text-slate-400">{f}</span>
        <strong className="mt-1 block text-xl">{summary?.counts[f]??0}</strong>
      </button>)}
    </div>
    <div className={panel+" space-y-4"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Input aria-label="搜索 Agent" placeholder="名称、模式、版本或凭据前缀" containerClassName="w-full sm:w-64"
          value={query} onChange={e=>change({...params,query:e.target.value,page:1})}/>
        <div className="flex flex-wrap items-center gap-2">
          <button className={button} disabled={loading} onClick={refresh}><RefreshCw size={14}/>刷新</button>
          <button className={button} onClick={download}><Download size={14}/>{release?"安装包 v"+release:"安装包下载"}</button>
          <button className="inline-flex items-center gap-2 rounded-lg bg-cyan-700 px-3 py-2 text-xs text-white hover:bg-cyan-600" onClick={()=>manage()}>
            <ServerCog size={14}/>部署 Agent</button>
        </div>
      </div>
      <DataTable label="Agent 节点" header={<>
        <th>节点 / 凭据前缀</th><th>连接 / 最近上报</th><th>运行版本</th><th>采集健康</th><th>已发送 / 排队</th><th>丢弃 / 失败批次</th><th className="text-right">操作</th>
      </>}>
        {!rows.length && <tr><td colSpan={7} className="text-center text-slate-500">{loading?"正在加载…":summary?.counts[filters[0]]?"没有匹配的节点":"暂无节点，部署 Agent 后可在这里查看运行状态"}</td></tr>}
        {rows.map(({agent:a,health,version,managed,tags})=><Fragment key={a.id}><tr>
          <td className="max-w-52 break-all font-medium">{a.name}<span className={muted}>{a.mode==="unified"?"统一 Agent":a.mode} · {a.tokenPrefix}</span>
            {a.mode==="unified" && <span className={muted}>{a.logCollections?.length??0} 个日志源 · {a.pendingLogs??"—"} 个候选待确认</span>}</td>
          <td className="whitespace-nowrap"><span className={"mr-2 inline-block size-2 rounded-full "+(a.online?"bg-emerald-500":"bg-slate-400")}/>{tags[1]}
            <span className={muted}>{formatRelativeTime(a.lastHeartbeatAt)}</span></td>
          <td className="break-all">{a.version||"—"}<span className={muted}>{version}</span></td>
          <td className="min-w-36"><span className={health.state==="需关注"?"text-amber-600 dark:text-amber-300":""}>{health.state}</span>
            <span className={muted}>{health.reason}</span></td>
          <td>{health.stats?health.stats.sentEvents.toLocaleString()+" / "+health.stats.queued:"—"}</td>
          <td>{health.stats?health.stats.droppedCount+" / "+health.stats.failedBatches:"—"}</td>
          <td className="text-right">{a.status==="active" && <div className="inline-flex flex-wrap justify-end gap-1.5 whitespace-nowrap">
            {a.mode==="unified" && <button aria-expanded={expanded===a.id} className={button+" text-cyan-700 dark:text-cyan-300"}
              onClick={()=>setExpanded(expanded===a.id?"":a.id)}>{expanded===a.id?"收起设置":"采集设置"}</button>}
            {(a.mode==="logs" || a.mode==="unified") && <button className={button} onClick={()=>logs(a.id)}>日志源</button>}
            {tags.includes("可升级") && <button className={button} onClick={()=>manage(a.id,true)}>升级</button>}
            {managed && <button className={button} onClick={()=>manage(a.id)}>SSH 卸载</button>}
            <ConfirmButton compact title="吊销探针凭据？" target={a.name+" · "+a.tokenPrefix}
              description="吊销后无法继续上报心跳和采集数据，目标机上的服务会保留。" confirmLabel="吊销凭据"
              onConfirm={()=>revoke(a.id)}>吊销</ConfirmButton>
          </div>}</td>
        </tr>
          {expanded===a.id && a.mode==="unified" && a.status==="active" && <tr><td colSpan={7}>
            <ModulePanel key={JSON.stringify(a.collectionPolicy)} agent={a} refresh={refresh} logs={()=>logs(a.id)}/>
          </td></tr>}
        </Fragment>)}
      </DataTable>
      <Pagination label="Agent 分页" compact page={summary?.page??1} pageSize={size} total={summary?.total??0}
        onPageChange={page=>change({...params,page})} onPageSizeChange={n=>change({...params,size:n,page:1})}/>
      <p className={muted}>每 30 秒刷新。最近 2 分钟有心跳或上报视为在线。已发送为各来源上报总数，API 请求量按合并后的访问记录统计。计数自进程启动累计，健康状态依据近期采集计数与日志源状态判断，升级后以心跳版本为准。</p>
    </div>
  </div>;
}

const moduleLabels = [
  ["host", "主机监控"], ["network", "HTTP 旁路采集"], ["discovery", "服务与日志发现"], ["logs", "访问日志采集"],
] as const;

function ModulePanel({agent,refresh,logs}:{agent:AgentNodeDTO;refresh:()=>void;logs:()=>void}) {
  const desired = desiredPolicy(agent.collectionPolicy);
  const [draft,setDraft] = useState(desired);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const status = moduleStatus.safeParse(agent.statsJson?.modules).data;
  const host = hostSnapshot(agent.statsJson);
  const files = sourceStats.array().max(8).safeParse(agent.statsJson?.logCollections).data ?? [];
  const detail:Record<keyof CollectionPolicy,string> = {
    host:agent.hostFresh && host ? "CPU "+(host.values.cpuPct?.toFixed(1)??"—")+"% · "+(host.values.cores??"—")+" 核" : "等待主机指标",
    network:status ? status.iface+" · "+status.ports+" · "+status.captured.toLocaleString()+" 条已入队" : "按安装时指定的网卡和端口采集",
    discovery:(agent.serviceCount??"—")+" 个服务 · "+(agent.pendingLogs??"—")+" 个候选待确认",
    logs:(agent.logCollections?.length??0)+" / 8 个日志源",
  };
  const state = (key:keyof CollectionPolicy) => {
    if (!agent.online) return "离线";
    if (!status || status.applied[key]!==desired[key]) return "等待同步";
    if (!desired[key]) return "已关闭";
    if (key==="network") return {running:"采集中",starting:"启动中",off:"未启动",error:"重试中"}[status.networkState];
    if (key==="logs" && !agent.logCollections?.length) return "待配置";
    return "已开启";
  };
  async function save(){
    setBusy(true);
    setError("");
    try {
      await apiFetch("/api/v1/agents/"+encodeURIComponent(agent.id),{method:"PATCH",body:JSON.stringify(draft)});
      refresh();
    } catch(e) { setError(e instanceof Error?e.message:"保存采集设置失败"); }
    finally { setBusy(false); }
  }
  return <section className="space-y-4 rounded-lg bg-slate-50 p-4 dark:bg-slate-950">
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {moduleLabels.map(([key,label])=><label key={key} className={panel+" cursor-pointer"}>
        <span className="flex items-center gap-2 font-medium">
          <Checkbox checked={draft[key]} disabled={busy} onChange={e=>setDraft({...draft,[key]:e.target.checked})}/>
          {label}
        </span>
        <span className={muted+" break-all"}>{state(key)} · {detail[key]}</span>
      </label>)}
    </div>
    {!!agent.logCollections?.length && <ul className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
      {agent.logCollections.map(file=>{
        const current=files.find(s=>s.path===file.path);
        const status=!agent.online?"离线":!desired.logs?"已暂停":current?COLLECTION_STATUS[current.state]??"未知":"等待同步";
        return <li key={file.path} className="flex flex-wrap items-center justify-between gap-3 py-3">
          <code className="break-all">{file.path}</code>
          <span>{status}{current && desired.logs && agent.online && " · 已确认 "+(current.confirmedLines??0)+" 行 · 重试 "+(current.retries??0)+" 次"}</span>
        </li>;
      })}
    </ul>}
    <div className="flex flex-wrap items-center justify-between gap-3">
      <p className={muted}>设置随心跳同步。暂停日志会保留文件配置和进度。旁路采集仅分析可见的 HTTP，不上传原始报文。</p>
      <div className="flex gap-2">
        <button className={button} onClick={logs}>发现与确认日志源</button>
        <button className={button+" bg-cyan-700 text-white disabled:opacity-50"} disabled={busy || moduleLabels.every(([k])=>draft[k]===desired[k])} onClick={save}>
          {busy?"保存中…":"保存设置"}
        </button>
      </div>
    </div>
    {error && <p role="alert" className="text-rose-600 dark:text-rose-400">{error}</p>}
  </section>;
}
