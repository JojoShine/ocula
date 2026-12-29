"use client";

import type { ReportingView } from "@/app/api/v1/agents/[id]/reporting/route";
import { Fragment, useEffect, useRef, useState } from "react";
import { ArrowUpCircle, Download, Loader2, RefreshCw, ServerCog } from "lucide-react";
import { agentFilters as filters, flowWatch, nodeStatus, versionState, type NodeQuery, type NodeSummary } from "@/lib/agent-management";
import { desiredPolicy, moduleStatus, type CollectionPolicy } from "@/lib/agent-policy";
import { COLLECTION_STATUS, sourceStats } from "@/lib/agent-log-sources";
import { hostSnapshot } from "@/lib/host-metrics";
import { useReadOnly } from "@/lib/read-only";
import { apiFetch, formatRelativeTime, type AgentNodeDTO } from "@/lib/ui-types";
import { AgentPorts } from "./AgentPorts";
import { DataTable } from "./ui/DataTable";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination } from "./ui/Pagination";
import { Checkbox, Input } from "./ui/Input";

const panel="min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";
const button="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-500 dark:border-slate-700";
const muted="mt-1 block text-xs font-normal text-slate-500 dark:text-slate-400";
export function AgentNodes({sessionAgent,params,change,summary,agents,release,loading,refresh,manage,download,revoke,logs}:{
  sessionAgent?:string;params:NodeQuery;change:(next:NodeQuery)=>void;summary?:NodeSummary;
  agents:AgentNodeDTO[];release:string|null;loading:boolean;refresh:()=>void;
  logs:(id:string)=>void;manage:(id?:string,upgrade?:boolean)=>void;download:()=>void;revoke:(id:string)=>void;
}) {
  const readOnly = useReadOnly();
  const [expanded,setExpanded]=useState(sessionAgent??"");
  const [upgradingId,setUpgradingId]=useState<string|null>(null);
  const [upgradeResult,setUpgradeResult]=useState<{ok:boolean;agentName:string;message:string}|null>(null);
  const {filter,query,size} = params;
  const rows=agents.map(agent=>({agent,...nodeStatus(agent,release,summary?.at??Date.now())}));

  async function directUpgrade(agent:AgentNodeDTO) {
    if (!release || !agent.sshDevice || upgradingId) return;
    setUpgradingId(agent.id);
    setUpgradeResult(null);
    try {
      const res = await apiFetch<{ok:boolean;error?:string;steps?:{step:string;ok:boolean;message:string}[]}>("/api/v1/agents/ssh-upgrade", {
        method:"POST",
        body:JSON.stringify({agentId:agent.id,release,sshDeviceId:agent.sshDevice.id}),
      });
      if (res.ok) {
        const lastMsg = res.steps?.[res.steps.length - 1]?.message ?? `已升级至 v${release}，等待心跳确认版本`;
        setUpgradeResult({ok:true,agentName:agent.name,message:lastMsg});
        refresh();
      } else {
        setUpgradeResult({ok:false,agentName:agent.name,message:res.error ?? "升级失败，请检查目标主机连通性与权限"});
      }
    } catch (e) {
      setUpgradeResult({ok:false,agentName:agent.name,message:e instanceof Error ? e.message : "升级请求失败"});
    } finally {
      setUpgradingId(null);
    }
  }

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
          {!readOnly && <button className="inline-flex items-center gap-2 rounded-lg bg-cyan-700 px-3 py-2 text-xs text-white hover:bg-cyan-600" onClick={()=>manage()}>
            <ServerCog size={14}/>部署 Agent</button>}
        </div>
      </div>
      {upgradeResult && <div role={upgradeResult.ok?"status":"alert"} className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
        upgradeResult.ok
          ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
          : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300"
      }`}>
        <span className="break-all"><strong>{upgradeResult.agentName}</strong>：{upgradeResult.message}</span>
        <button className="shrink-0 underline opacity-80 hover:opacity-100" onClick={()=>setUpgradeResult(null)}>关闭</button>
      </div>}
      <DataTable pagination={{page:summary?.page??1,pageSize:size,total:summary?.total??0}} label="Agent 节点" header={<>
        <th>节点 / 凭据前缀</th><th>连接 / 最近上报</th><th>运行版本</th><th>采集健康</th><th>已发送 / 排队</th><th>丢弃 / 失败批次</th><th className="text-right">操作</th>
      </>}>
        {!rows.length && <tr><td colSpan={7} className="text-center text-slate-500">{loading?"正在加载…":summary?.counts[filters[0]]?"没有匹配的节点":"暂无节点，部署 Agent 后可在这里查看运行状态"}</td></tr>}
        {rows.map(({agent:a,health,version,managed,tags})=><Fragment key={a.id}><tr>
          <td className="max-w-52 break-all font-medium">{a.name}<span className={muted}>{a.statsJson?.platform==="windows"?(a.statsJson.inventoryCapable===true?"Windows 统一":"Windows 只读"):a.mode==="unified"?"统一 Agent":a.mode} · {a.tokenPrefix}</span>
            {a.mode==="unified" && <span className={muted}>{a.logCollections?.length??0} 个日志源 · {a.pendingLogs??"—"} 个候选待确认</span>}</td>
          <td className="whitespace-nowrap"><span className={"mr-2 inline-block size-2 rounded-full "+(a.online?"bg-emerald-500":"bg-slate-400")}/>{tags[1]}
            <span className={muted}>{formatRelativeTime(a.lastHeartbeatAt)}</span></td>
          <td className="break-all">{a.version||"—"}<span className={muted}>{version}</span></td>
          <td className="min-w-36"><span className={health.state==="需关注"?"text-amber-600 dark:text-amber-300":""}>{health.state}</span>
            <span className={muted}>{health.reason}</span>
            {a.status==="active" && a.mode==="unified" && a.statsJson?.platform!=="windows" && expanded!==a.id && (!a.flowEnabled || !a.flowDNS || !a.flowProcess) &&
              <button className="mt-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300" onClick={()=>setExpanded(a.id)}>
                {!a.flowEnabled?"配置网络会话":"配置会话关联"}
              </button>}</td>
          <td>{health.stats?health.stats.sentEvents.toLocaleString()+" / "+health.stats.queued:"—"}</td>
          <td>{health.stats?health.stats.droppedCount+" / "+health.stats.failedBatches:"—"}</td>
          <td className="text-right">{a.status==="active" && <div className="inline-flex flex-wrap justify-end gap-1.5 whitespace-nowrap">
            {a.mode==="unified" && <button aria-expanded={expanded===a.id} className={button+" text-cyan-700 dark:text-cyan-300"}
              onClick={()=>setExpanded(expanded===a.id?"":a.id)}>{expanded===a.id?"收起设置":"采集设置"}</button>}
            {(a.mode==="logs" || a.mode==="unified") && <button className={button} onClick={()=>logs(a.id)}>日志源</button>}
            {!readOnly && a.statsJson?.platform!=="windows" && tags.includes("可升级") && release && a.sshDevice && (
              <ConfirmButton
                compact
                disabled={upgradingId !== null}
                title="一键升级此 Agent？"
                target={`${a.name}（${a.sshDevice.username}@${a.sshDevice.host}:${a.sshDevice.port}）· ${a.version ?? "—"} → v${release}`}
                description="将复用「主机设备」中已保存的 SSH 凭据，自动识别现有安装路径并保留原配置、权限与网络抓包能力后平滑重启服务，失败会自动回滚。"
                confirmLabel="确认一键升级"
                onConfirm={()=>directUpgrade(a)}
              >
                {upgradingId === a.id ? <><Loader2 size={12} className="animate-spin"/>升级中…</> : <><ArrowUpCircle size={12}/>一键升级</>}
              </ConfirmButton>
            )}
            {!readOnly && a.statsJson?.platform!=="windows" && tags.includes("可升级") && (
              <button className={button} disabled={upgradingId !== null} onClick={()=>manage(a.id,true)}>
                {a.sshDevice ? "SSH 升级" : "升级"}
              </button>
            )}
            {!readOnly&&a.statsJson?.platform==="windows"&&tags.includes("可升级")&&<button className={button} onClick={()=>setExpanded(a.id)}>在线升级</button>}
            {!readOnly && managed && a.statsJson?.platform!=="windows" && <button className={button} onClick={()=>manage(a.id)}>SSH 卸载</button>}
            {!readOnly && <ConfirmButton compact title="吊销探针凭据？" target={a.name+" · "+a.tokenPrefix}
              description="吊销后无法继续上报心跳和采集数据，目标机上的服务会保留。" confirmLabel="吊销凭据"
              onConfirm={()=>revoke(a.id)}>吊销</ConfirmButton>}
          </div>}</td>
        </tr>
          {expanded===a.id && a.mode==="unified" && a.status==="active" && <tr><td colSpan={7}>
            <ModulePanel focusSession={sessionAgent===a.id} key={JSON.stringify(a.collectionPolicy)} agent={a} refresh={refresh} logs={()=>logs(a.id)}/>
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

function ModulePanel({agent,refresh,logs,focusSession}:{focusSession:boolean;agent:AgentNodeDTO;refresh:()=>void;logs:()=>void}) {
  const readOnly=useReadOnly();
  const sessionPanel = useRef<HTMLDivElement>(null);
  useEffect(()=>{if(focusSession) sessionPanel.current?.focus();},[focusSession]);
  const desired = desiredPolicy(agent.collectionPolicy);
  const [draft,setDraft] = useState(desired);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const status = moduleStatus.safeParse(agent.statsJson?.modules).data;
  const host = hostSnapshot(agent.statsJson);
  const files = sourceStats.array().max(8).safeParse(agent.statsJson?.logCollections).data ?? [];
  const detail:Record<keyof CollectionPolicy,string> = {
    windowsInventory:"进程、监听端口、组件、固件和更新缓存",
    nginxErrors:"统计上游超时、连接失败和响应异常",
    dockerLogs:"读取本机运行中容器输出，统计异常次数、覆盖数量与命中容器名",
    security:"SSH 失败、临时目录进程、关键文件变更，0.5.24 起分析系统日志",
    host:agent.hostFresh && host ? "CPU "+(host.values.cpuPct?.toFixed(1)??"—")+"% · "+(host.values.cores??"—")+" 核" : "等待主机指标",
    network:status ? status.iface+" · "+(status.portInventory?status.portInventory.active.length+" 个端口":status.ports)+" · "+status.captured.toLocaleString()+" 条已入队" : "按安装时指定的网卡和端口采集",
    discovery:(agent.serviceCount??"—")+" 个服务 · "+(agent.pendingLogs??"—")+" 个候选待确认",
    logs:(agent.logCollections?.length??0)+" / 8 个日志源",
  };
  const state = (key:keyof CollectionPolicy) => {
    if (!agent.online) return "离线";
    if (!status || !!status.applied[key]!==!!desired[key]) return "等待同步";
    if (!desired[key]) return "已关闭";
    if (key==="network") return {running:"采集中",starting:"启动中",off:"未启动",error:"重试中"}[status.networkState];
    if (key==="logs" && !agent.logCollections?.length) return "待配置";
    return "已开启";
  };
  async function save(){
    setBusy(true);
    setError("");
    try {
      await apiFetch("/api/v1/agents/"+encodeURIComponent(agent.id),{method:"PATCH",body:JSON.stringify(windows ? {
        ...draft,network:capable && draft.network,windowsInventory:agent.statsJson?.inventoryCapable===true && draft.windowsInventory,
      } : draft)});
      refresh();
    } catch(e) { setError(e instanceof Error?e.message:"保存采集设置失败"); }
    finally { setBusy(false); }
  }
  const capable=typeof agent.statsJson?.flowActive==="boolean";
  const watch=flowWatch.safeParse(agent.statsJson?.flowWatch).data;
  const logCapable=["已是当前版本","高于安装包"].includes(versionState(agent.version,"0.5.25"));
  const securityCapable=["已是当前版本","高于安装包"].includes(versionState(agent.version,"0.5.22"));
  const windows=agent.statsJson?.platform==="windows";
  const supportsLinks=windows ? capable : ["已是当前版本","高于安装包"].includes(versionState(agent.version,"0.5.1"));
  const canEnable=capable && desired.network && agent.online && !busy;
  async function toggleFlows(options?:{dns:boolean;process:boolean}){
    setBusy(true);setError("");
    try {
      await apiFetch("/api/v1/agents/"+encodeURIComponent(agent.id)+"/sessions",{
        method:"PATCH",body:JSON.stringify({enabled:options?true:!agent.flowEnabled,...options})});
      refresh();
    } catch(e){setError(e instanceof Error?e.message:"网络会话设置失败");}
    finally {setBusy(false);}
  }
  const networkControls=<>
    <div tabIndex={-1} ref={sessionPanel} className={panel+" flex flex-wrap items-center justify-between gap-3"}>
      <div><strong>网络会话采集 · {!agent.online?"离线":!capable?"待升级":agent.flowEnabled!==agent.statsJson?.flowActive?"等待心跳同步":agent.flowEnabled?"已启用":"已关闭"}</strong>
        {agent.flowEnabled && watch && <p className={muted}>{watch.last?"最近入库窗口结束于 "+new Date(watch.last).toLocaleString("zh-CN",{hour12:false}):"等待首个会话窗口"} · 每分钟汇总，超过 3 分钟未更新会提示</p>}
        <p className={muted+" leading-5"}>复用旁路网卡，仅统计本机 TCP / UDP 通信双方、端口和收发量。保留 7 天，关闭旁路会撤销授权。</p>
        <p className={muted}>{!agent.online?"请等待节点恢复在线后再开启。":!capable?"需要支持网络采集的统一探针通过 HTTPS 连接。":!desired.network?"请先勾选「HTTP 旁路采集」并保存设置。":!supportsLinks?"域名和进程关联需要统一 Agent 0.5.1 或以上版本。":!agent.flowEnabled?"可从平台一次开启三项，也可只开启会话，稍后单独授权关联。":"停用会话将同时关闭两项关联，HTTP 和日志采集继续运行。"}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {supportsLinks && (!agent.flowEnabled || (!agent.flowDNS && !agent.flowProcess)) &&
          <ConfirmButton compact disabled={!canEnable} title={agent.flowEnabled?"授权两项会话关联？":"授权开启三项采集？"} target={agent.name}
            description="本节点将统计旁路网卡可见的本机 TCP / UDP 通信双方 IP、端口、时间、协议和收发量，并关联可见的 DNS 域名和进程名称。仅使用现有权限，不采集报文正文或命令行。设置随心跳生效，开始新窗口。"
            confirmLabel="确认开启" onConfirm={()=>toggleFlows({dns:true,process:true})}>
            {agent.flowEnabled?"开启两项关联":"一键开启三项"}
          </ConfirmButton>}
        {agent.flowEnabled ? <button disabled={busy} className={button} onClick={()=>toggleFlows()}>停用会话</button>
          : <ConfirmButton compact disabled={!canEnable} title="授权采集网络会话？" target={agent.name}
            description="覆盖旁路网卡可见的本机通信，包括非 HTTP 连接。采集 IP、端口、时间、协议和双向字节数，不含报文内容。" confirmLabel="授权并开启"
            onConfirm={()=>toggleFlows()}>开启会话</ConfirmButton>}
      </div>
      <div className="flex w-full flex-wrap items-center gap-3 border-t border-slate-200 pt-3 dark:border-slate-800">
        {(["dns","process"] as const).map(k=>{
          const current=!!(k==="dns"?agent.flowDNS:agent.flowProcess);
          const label=k==="dns"?"DNS 域名":"进程名称";
          return <ConfirmButton key={k} compact disabled={!agent.flowEnabled || !canEnable || !supportsLinks} title={(current?"停用":"授权")+label+"关联？"} target={agent.name}
            description="只关联旁路可见的 DNS 解析结果或当前账号可见的进程名称，不提权。变更将开始新的会话窗口。"
            confirmLabel={current?"停用":"授权开启"} onConfirm={()=>toggleFlows({dns:!!agent.flowDNS,process:!!agent.flowProcess,[k]:!current})}>
              {label}关联 · {current?"已开启":"未开启"}
            </ConfirmButton>;
        })}
        <span className={muted}>只在本机可见范围内匹配。短连接、加密 DNS、跨用户进程可能无法关联。</span>
      </div>
    </div>
    <ReportingPanel id={agent.id} name={agent.name}/>
  </>;
  if(agent.statsJson?.platform==="windows"){
    const iis=agent.statsJson.logSources===true;
    const inventory=agent.statsJson.inventoryCapable===true;
    const events=agent.statsJson.eventsEnabled===true;
    return <section className={panel+" space-y-3"}>
      {!readOnly&&nodeStatus(agent,null,Date.now()).version==="可升级"&&<WindowsUpgrade agent={agent}/>}
      <h3 className="font-medium">{inventory?"Windows 统一采集":"Windows 只读采集"}</h3>
      <p className={muted}>仅使用本机授权的数据源。事件仅上传近 5 分钟计数和最近的事件编号、来源、时间。</p>
      <div className="flex flex-wrap gap-5">
        {(["host","security","discovery","logs",...(inventory?["windowsInventory" as const]:[]),...(capable?["network" as const]:[])] as const).map(key=>{
          const available=key==="host" || key==="windowsInventory" || key==="network" || (key==="security"?events:iis);
          const label={windowsInventory:"主机深度盘点",network:"HTTP 旁路采集",host:"主机指标",security:"Windows 事件日志",discovery:"发现 IIS 站点",logs:"IIS 访问日志"}[key];
          return <label className="flex items-center gap-2" key={key}>
            <Checkbox checked={available && !!draft[key]} disabled={busy||!available||(key==="security"||key==="windowsInventory")&&!draft.host}
              onChange={e=>setDraft({...draft,[key]:e.target.checked,...(key==="host"&&!e.target.checked?{security:false,windowsInventory:false}:{})})}/>
            {label} · {available?state(key):"本机未配置"}
          </label>;
        })}
      </div>
      {inventory&&<p className={muted}>深度盘点包括进程名、端口、TCP 对端、软件、固件和补丁缓存。{agent.statsJson.intelEnabled===true?"同时开启事件与盘点后，比对进程文件哈希。":""}
        {capable?" 本机已授权 "+detail.network:" 旁路需在本机配置 Npcap、网卡和端口，详见「安装包下载 → Npcap 驱动」。"}</p>}
      {iis&&<button className={button} onClick={logs}>验证 IIS 日志源</button>}
      <button className={button} disabled={busy} onClick={save}>{busy?"保存中…":"保存设置"}</button>
      {error&&<p role="alert">{error}</p>}
      {capable&&networkControls}
    </section>;
  }
  return <section className="space-y-4 rounded-lg bg-slate-50 p-4 dark:bg-slate-950">
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {moduleLabels.map(([key,label])=><label key={key} className={panel+" cursor-pointer"}>
        <span className="flex items-center gap-2 font-medium">
          <Checkbox checked={draft[key]} disabled={busy} onChange={e=>setDraft({...draft,[key]:e.target.checked,
            ...(key==="host"&&!e.target.checked?{security:false,nginxErrors:false,dockerLogs:false}:{})})}/>
          {label}
        </span>
        <span className={muted+" break-all"}>{state(key)} · {detail[key]}</span>
      </label>)}
    </div>
    <label className="flex items-center gap-2 text-sm">
      <Checkbox checked={!!draft.security} disabled={busy||!draft.host||(!securityCapable&&!draft.security)}
        onChange={e=>setDraft({...draft,security:e.target.checked})}/>
      <span>主机入侵检测 · {securityCapable?state("security"):"需升级至 0.5.22 或更高版本"}
        <span className={muted}>{detail.security}。需启用主机监控并使用 Linux 和 HTTPS。</span>
      </span>
    </label>
    {(["nginxErrors","dockerLogs"] as const).map(key=><label key={key} className="flex items-center gap-2 text-sm">
      <Checkbox checked={!!draft[key]} disabled={busy||!draft.host||(!logCapable&&!draft[key])}
        onChange={e=>setDraft({...draft,[key]:e.target.checked})}/>
      <span>{key==="nginxErrors"?"Nginx 错误日志":"Docker 容器日志"} · {logCapable?state(key):"需升级至 0.5.25 或更高版本"}
        <span className={muted}>{detail[key]}。需启用主机监控并使用 Linux 和 HTTPS。</span>
      </span>
    </label>)}
    <p className={muted}>统一 Agent 0.5.27 起，主机开启 OCULA_LOG_EVIDENCE=1 时，已授权日志触发告警会自动回传首次和最近命中片段。明文可能包含敏感信息，加密保留 24 小时，仅管理员可查看。</p>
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
      <p className={muted}>设置随心跳同步。暂停日志会保留文件配置和进度。旁路采集仅分析可见的 HTTP。报文授权请在下方单独保存。</p>
      <div className="flex gap-2">
        <button className={button} onClick={logs}>发现与确认日志源</button>
        <button className={button+" bg-cyan-700 text-white disabled:opacity-50"} disabled={busy || !!draft.security===!!desired.security && !!draft.nginxErrors===!!desired.nginxErrors && !!draft.dockerLogs===!!desired.dockerLogs && moduleLabels.every(([k])=>draft[k]===desired[k])} onClick={save}>
          {busy?"保存中…":"保存设置"}
        </button>
      </div>
    </div>
    {error && <p role="alert" className="text-rose-600 dark:text-rose-400">{error}</p>}
    <AgentPorts id={agent.id} name={agent.name}/>
    {networkControls}
  </section>;
}

function ReportingPanel({id,name}:{id:string;name:string}) {
  const url="/api/v1/agents/"+encodeURIComponent(id)+"/reporting";
  const [view,setView]=useState<ReportingView>();
  const [edits,setEdits]=useState<ReportingView["draft"]>();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [reload,setReload]=useState(0);
  useEffect(()=>{
    let active=true;
    const controller=new AbortController();
    async function load(){
      try {
        const next=await apiFetch<ReportingView>(url,{signal:controller.signal});
        if(active)setView(next);
      } catch(e) {if(active)setError(e instanceof Error?e.message:"读取报文设置失败");}
    }
    void load();
    const timer=setInterval(()=>{if(!document.hidden)void load();},30000);
    return ()=>{active=false;controller.abort();clearInterval(timer);};
  },[url,reload]);
  const draft=edits??view?.draft;
  const refresh=()=>{setEdits(undefined);setError("");setReload(n=>n+1);};
  const retry=<button className={button} disabled={busy} onClick={refresh}>刷新状态</button>;
  if(!view||!draft)return <div className={panel}>{error||"正在读取报文授权…"} {retry}</div>;
  const {stats,engines,blocked,legacy,changed,options}=view;
  const enabled=draft.passive||draft.packets;
  const selected=options.filter(o=>draft.businessIds.includes(o.id)&&o.scopes.length);
  const stale=draft.fingerprint!==view.draft.fingerprint||draft.revision!==view.draft.revision;
  const sync=changed?"范围已变化，暂停上报":!view.draft.revision?(legacy?"沿用原配置":"未授权"):
    blocked||stats?.revision!==view.draft.revision?"等待同步":"已同步";
  async function save(){
    setBusy(true);setError("");
    try {
      await apiFetch(url,{method:"PATCH",body:JSON.stringify(draft)});
      setView(undefined);refresh();
    } catch(e){setError(e instanceof Error?e.message:"保存报文授权失败");}
    finally {setBusy(false);}
  }
  const when=(ms:number)=>ms>0?new Date(ms).toLocaleString():"暂无";
  return <div className={panel+" space-y-4 whitespace-normal text-sm"}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h4 className="font-semibold">报文上报 <span className="ml-2 font-normal text-slate-500">{sync}</span></h4>
      {retry}
    </div>
    <div className="flex flex-wrap items-center gap-3">
      <strong>普通接口采样 · {view.samplePackets?(view.samplingReady?"已启用":"等待生效"):"已关闭"}</strong>
      <ConfirmButton key={String(view.samplePackets)} disabled={busy||(!view.samplingReady&&!view.samplePackets)} target={name}
        title={view.samplePackets?"关闭普通采样？":"开启普通采样？"} confirmLabel={view.samplePackets?"关闭采样":"开启采样"}
        description={view.samplePackets?"停止采样并暂停查看已有普通样本。":"只在现有报文授权内采样，管理员查看业务字段会留下审计记录。"}
        onConfirm={async()=>{
        const next=!view.samplePackets;
        setBusy(true);setError("");
        try{
          await apiFetch(url,{method:"PATCH",body:JSON.stringify({samplePackets:next})});
          setView(undefined);refresh();
        }catch(e){setError(e instanceof Error?e.message:"更新采样失败");}
        finally{setBusy(false);}
      }}>{view.samplePackets?"关闭采样":"开启采样"}</ConfirmButton>
      <p className={muted}>需要 0.5.5 及以上、HTTPS 和风险原文补传。沿用报文授权范围，单接口每 15 分钟 2xx 和非 2xx 各最多 1 条，合计保留 3 条、最长 24 小时。重新保存报文授权后需重新开启。</p>
    </div>
    {legacy && <p className="text-amber-600 dark:text-amber-400">当前由节点文件和 Web 白名单控制。下方仅显示 Web 授权，首次保存会替换原范围。{!blocked&&<button className={button} onClick={()=>setEdits({...draft,passive:false,packets:false})}>准备停用原授权</button>}</p>}
    {blocked && <p className="text-amber-600 dark:text-amber-400">{blocked}</p>}
    <div className="grid gap-3 lg:grid-cols-2">
      {([["passive","过滤报文上报","将过滤后的 HTTP 请求和响应送入 CRS / ZAP 队列，包含未命中风险的流量。"],
        ["packets","风险原文补传","待处置和观察中的风险均按回执补传对应报文，不受普通采样间隔限制，过滤凭据、加密保存。默认脱敏，管理员可按需查看允许的业务字段。"]] as const).map(([key,label,help])=>
        <label key={key} className={panel+" flex items-start gap-3"}>
          <Checkbox checked={draft[key]} disabled={busy||!!blocked&&!draft[key]} onChange={e=>setEdits({...draft,[key]:e.target.checked})}/>
          <span className="space-y-2"><strong>{label}</strong><span className={muted}>{help}</span>
            <span className={muted}>本次启动已{key==="passive"?"入队":"保存"} {stats?.[key]??"—"} 条 · 最近上报 {stats?when(key==="passive"?stats.lastPassive:stats.lastPacket):"—"}</span>
          </span>
        </label>)}
    </div>
    {enabled && <fieldset className="space-y-2">
      <legend className="font-medium">授权业务 · 按以下主机与路径前缀匹配，含子路径</legend>
      {!options.some(o=>o.scopes.length) && <p>请先在业务系统登记准确主机和路径前缀。</p>}
      <div className="grid max-h-64 gap-2 overflow-y-auto sm:grid-cols-2">
        {options.map(o=><label key={o.id} className="flex min-w-0 items-start gap-2 py-1">
          <Checkbox disabled={busy||!!blocked||!o.scopes.length} checked={!!o.scopes.length&&draft.businessIds.includes(o.id)}
            onChange={e=>setEdits({...draft,businessIds:[...selected.filter(s=>s.id!==o.id).map(s=>s.id),...(e.target.checked?[o.id]:[])]})}/>
          <span className="min-w-0 break-all">{o.name}<span className={muted}>{o.scopes.map(s=>s.host+(s.port?":"+s.port:"")+s.path).join("、")||"缺少可用的主机与路径规则"}</span></span>
        </label>)}
      </div>
    </fieldset>}
    <div className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
      <p>全站过滤报文 · 最近一批　{engines?engines.enabled.map(k=>
        (k==="crs"?"OWASP CRS":"ZAP")+" "+(engines[k]?engines[k].checked+" 条（"+when(engines[k].at*1000)+"）":"等待处理")).join("　"):"暂无引擎回执，请检查引擎安装和定时任务"}</p>
      {engines && <p>待处理 {engines.queued} 个文件 · 本轮过期 {engines.expired} 个 · 状态更新 {when(engines.at*1000)}
        {(engines.failed||Date.now()-engines.at*1000>300000)&&<span className="text-amber-600">　检测失败或状态过期，请检查定时任务</span>}</p>}
      {!!stats?.errors && <p className="text-amber-600">本次启动有 {stats.errors} 批报文未全部接收，请检查授权范围、报文格式和队列余量。</p>}
      {changed&&<p>已登记的范围发生变更，请核对后重新保存。</p>}
      {stale&&<p>设置已变化，请刷新后重新选择。</p>}
      {error&&<p role="alert" className="text-rose-600">{error}</p>}
    </div>
    <button className={button+" bg-cyan-700 text-white disabled:opacity-50"} onClick={save}
      disabled={busy||stale||(!edits&&!changed)||!!blocked&&(enabled||!draft.revision)||enabled&&!selected.length}>
      {busy?"保存中…":"保存报文授权"}
    </button>
  </div>;
}

function WindowsUpgrade({agent}:{agent:AgentNodeDTO}){
  const url="/api/v1/agents/windows-update";
  const [pkg,setPackage]=useState<{version:string;sha256:string}>();
  const [notice,setNotice]=useState("");
  useEffect(()=>{
    const controller=new AbortController();
    apiFetch<{version:string;sha256:string}>(url,{signal:controller.signal}).then(setPackage).catch(e=>{
      if(!controller.signal.aborted)setNotice(e instanceof Error?e.message:"更新包不可用");
    });
    return ()=>controller.abort();
  },[]);
  return <div className={panel+" space-y-2"}>
    <h3 className="font-medium">Windows 在线升级</h3>
    {pkg&&<>
      <p className={muted}>在目标机独立核对 ZIP 的 SHA-256 后，以管理员身份运行新版安装器的授权命令。授权窗口为 10 分钟，也可双击 EXE 原地更新。</p>
      <code className="block break-all text-xs">.\ocula-windows-amd64-setup.exe --allow-update {pkg.sha256}</code>
      <ConfirmButton compact title="授权此节点更新？" target={agent.name+" · "+agent.version+" → win-"+pkg.version}
        description="仅允许本机批准的包。更新会重启服务并验证心跳，失败时尝试回滚。" confirmLabel="授权升级"
        onConfirm={async()=>{try{
          await apiFetch(url,{method:"PATCH",body:JSON.stringify({id:agent.id,sha256:pkg.sha256})});
          setNotice("已授权，等待本机安装器领取。以新版本心跳为准。");
        }catch(e){setNotice(e instanceof Error?e.message:"授权失败");}}}>一键升级</ConfirmButton>
    </>}
    {notice&&<p role="status">{notice}</p>}
  </div>;
}
