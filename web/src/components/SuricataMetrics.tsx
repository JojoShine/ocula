"use client";

import {useEffect,useState} from "react";
import {RefreshCw} from "lucide-react";
import type {LiveNode} from "@/app/api/v1/external-alerts/route";
import {apiFetch,formatDateTime} from "@/lib/ui-types";

const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const number=(n:number)=>n.toLocaleString("zh-CN");

export function SuricataMetrics({target}:{target?:{host:string;port:number}}){
  const [nodes,setNodes]=useState<LiveNode[]>();
  const [error,fail]=useState(false);
  const [revision,reload]=useState(0);
  useEffect(()=>{
    const controller=new AbortController(),signal=controller.signal;
    async function load(){
      try{
        const data=await apiFetch<LiveNode[]>("/api/v1/external-alerts?provider=suricata&metrics=1",{signal,cache:"no-store"});
        if(!signal.aborted){setNodes(data);fail(false);}
      }catch{if(!signal.aborted)fail(true);}
    }
    void load();
    const timer=setInterval(()=>{if(!document.hidden)void load();},60000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[revision]);
  const visible=nodes?.filter(n=>!target||n.host===target.host&&n.port===target.port);
  if(!error&&!visible?.length)return null;
  return <section className="space-y-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
    <div className="flex items-center justify-between gap-2">
      <h4 className="text-sm font-medium">Suricata 实时检测链路</h4>
      <button type="button" className="flex items-center gap-1 text-xs text-cyan-700 dark:text-cyan-300"
        onClick={()=>reload(n=>n+1)}><RefreshCw size={13}/>刷新统计</button>
    </div>
    {error&&<p role="alert" className="text-xs text-amber-600">统计刷新失败，请稍后重试。</p>}
    {visible?.map(({host,port,metrics:m})=>{
      const id=host+":"+port;
      if(!m)return <p key={id} className={muted}>{id} · 暂无统计，请检查实时转发器版本与运行状态。</p>;
      const outside=m.address+m.port+m.domain+m.path;
      const unclassified=m.protocol+m.invalid;
      const alerts=m.hits-(m.client??0)-outside-unclassified;
      const delivery=m.failures||m.lost?"失败 "+number(m.failures)+" 次 · 丢失 "+number(m.lost)+" 条":"0";
      const stale=Date.now()-Date.parse(m.receivedAt)>180000;
      const items=[["规则命中",number(m.hits)],["普通行为识别",number(m.client??0)],["授权范围外",number(outside)],["安全告警",number(alerts)],["投递异常",delivery]] as const;
      return <div key={id} className="space-y-2">
        <div className={muted+" flex flex-wrap gap-x-3"}>
          <span>{id}</span><span>转发器累计自 {formatDateTime(new Date(m.started*1000).toISOString())}</span>
          <span className={stale?"text-amber-600 dark:text-amber-400":""}>{stale?"统计已过期 · ":""}最近上报 {formatDateTime(m.receivedAt)}</span>
          <span>采集包 {number(m.packets)} · HTTP 事务 {number(m.http)}</span>
        </div>
        <dl className="grid grid-cols-2 gap-2 rounded-lg bg-slate-400/5 p-2 sm:grid-cols-5">
          {items.map(([name,value])=><div key={name} className="min-w-0 px-1">
            <dt className={muted}>{name}</dt>
            <dd className={"break-all font-semibold tabular-nums "+(name==="投递异常"&&value!=="0"?"text-amber-600 dark:text-amber-400":"")}>{value}</dd>
          </div>)}
        </dl>
        <details className={muted}>
          <summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">命中明细 · 新增入库 {number(m.added)} · 重复 {number(m.duplicates)} · 排队中 {number(m.queued)}{unclassified>0&&" · 无法归类 "+number(unclassified)}</summary>
          <p className="mt-1">普通行为仅统计低级别 Go 客户端识别，不产生安全告警。</p>
          <p>授权范围外 · 地址不符 {number(m.address)} · 端口不符 {number(m.port)} · 域名不符 {number(m.domain)} · 路径不符 {number(m.path)}</p>
          <p>无法归类 · 缺少 HTTP 主机或路径 {number(m.protocol)} · 无效告警 {number(m.invalid)}</p>
          <p>发送失败 {number(m.failures)} 次（含重试） · 丢失 {number(m.lost)} 条 · 无法解析的事件 {number(m.malformed)} · 内核丢包 {number(m.kernelDrops)}</p>
          <p>安全告警按通过筛选的事件计数，投递前尚未去重。采集量随传感器重启清零，告警和投递量随转发器重启清零。入库量以控制台回执为准，包含已处理记录。</p>
        </details>
      </div>;
    })}
  </section>;
}
