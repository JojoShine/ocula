"use client";

import { useState } from "react";
import { Download, RefreshCw, ServerCog } from "lucide-react";
import { collectionHealth, versionState } from "@/lib/agent-management";
import { formatRelativeTime, type AgentNodeDTO } from "@/lib/ui-types";
import { DataTable } from "./ui/DataTable";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination } from "./ui/Pagination";
import { Input } from "./ui/Input";

const panel="min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";
const button="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-500 dark:border-slate-700";
const muted="mt-1 block text-xs font-normal text-slate-500 dark:text-slate-400";
const filters=["全部节点","在线","离线","需关注","可升级","已吊销"];
export function AgentNodes({agents,release,loading,refresh,manage,download,revoke}:{
  agents:AgentNodeDTO[];release:string|null;loading:boolean;refresh:()=>void;
  manage:(id?:string,upgrade?:boolean)=>void;download:()=>void;revoke:(id:string)=>void;
}) {
  const [filter,setFilter]=useState(filters[0]);
  const [query,search]=useState("");
  const [page,turn]=useState(1);
  const [size,resize]=useState(10);
  const rows=agents.map(agent=>{
    const health=collectionHealth(agent);
    const active=agent.status==="active";
    const version=versionState(agent.version,release);
    const managed=active && agent.mode!=="replay";
    const tags=[filters[0],active?agent.online?"在线":"离线":"已吊销"];
    if (["需关注","数据不足"].includes(health.state)) tags.push("需关注");
    if (managed && version==="可升级") tags.push("可升级");
    return {agent,health,version,managed,tags};
  });
  const filtered=rows.filter(({agent:a,tags})=>tags.includes(filter) &&
    [a.name,a.tokenPrefix,a.mode,a.version].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  const current=Math.min(page,Math.max(1,Math.ceil(filtered.length/size)));
  return <div className="space-y-4 text-sm tabular-nums">
    <div className="grid grid-cols-3 gap-3 xl:grid-cols-6">
      {filters.map(f=><button key={f} aria-pressed={filter===f} onClick={()=>{setFilter(f);turn(1);}}
        className={panel+" text-left transition hover:border-cyan-500 aria-pressed:border-cyan-500 aria-pressed:ring-1 aria-pressed:ring-cyan-500"}>
        <span className="text-xs text-slate-500 dark:text-slate-400">{f}</span>
        <strong className="mt-1 block text-xl">{rows.filter(r=>r.tags.includes(f)).length}</strong>
      </button>)}
    </div>
    <div className={panel+" space-y-4"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Input aria-label="搜索 Agent" placeholder="名称、模式、版本或凭据前缀" containerClassName="w-full sm:w-64"
          value={query} onChange={e=>{search(e.target.value);turn(1);}}/>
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
        {!filtered.length && <tr><td colSpan={7} className="text-center text-slate-500">{loading?"正在加载…":agents.length?"没有匹配的节点":"暂无节点，部署 Agent 后可在这里查看运行状态"}</td></tr>}
        {filtered.slice((current-1)*size,current*size).map(({agent:a,health,version,managed,tags})=><tr key={a.id}>
          <td className="max-w-52 break-all font-medium">{a.name}<span className={muted}>{a.mode} · {a.tokenPrefix}</span></td>
          <td className="whitespace-nowrap"><span className={"mr-2 inline-block size-2 rounded-full "+(a.online?"bg-emerald-500":"bg-slate-400")}/>{tags[1]}
            <span className={muted}>{formatRelativeTime(a.lastHeartbeatAt)}</span></td>
          <td className="break-all">{a.version||"—"}<span className={muted}>{version}</span></td>
          <td className="min-w-36"><span className={health.state==="需关注"?"text-amber-600 dark:text-amber-300":""}>{health.state}</span>
            <span className={muted}>{health.reason}</span></td>
          <td>{health.stats?health.stats.sentEvents.toLocaleString()+" / "+health.stats.queued:"—"}</td>
          <td>{health.stats?health.stats.droppedCount+" / "+health.stats.failedBatches:"—"}</td>
          <td className="text-right">{a.status==="active" && <div className="inline-flex flex-wrap justify-end gap-1.5 whitespace-nowrap">
            {tags.includes("可升级") && <button className={button} onClick={()=>manage(a.id,true)}>升级</button>}
            {managed && <button className={button} onClick={()=>manage(a.id)}>SSH 卸载</button>}
            <ConfirmButton compact title="吊销探针凭据？" target={a.name+" · "+a.tokenPrefix}
              description="吊销后无法继续上报心跳和采集数据，目标机上的服务会保留。" confirmLabel="吊销凭据"
              onConfirm={()=>revoke(a.id)}>吊销</ConfirmButton>
          </div>}</td>
        </tr>)}
      </DataTable>
      <Pagination label="Agent 分页" compact page={current} pageSize={size} total={filtered.length}
        onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
      <p className={muted}>每 30 秒刷新。最近 2 分钟有心跳或上报视为在线。计数自进程启动累计，健康状态依据近期采集计数与日志源状态判断，升级后以心跳版本为准。</p>
    </div>
  </div>;
}
