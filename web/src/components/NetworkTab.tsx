"use client";

import { useEffect, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, Radio, RefreshCw, ArrowUpDown, ArrowUp, ArrowDown } from "lucide-react";
import {ServerErrors,type ErrorWindow} from "./ServerErrors";
import { MarkButton,Labels } from "./TrafficMarks";
import { SessionSetupHint } from "./SessionSetupHint";
import { Pagination, usePageHeight } from "./ui/Pagination";
import { Select } from "./ui/Select";
import { apiFetch, formatTraffic as format } from "@/lib/ui-types";

import { defaultPreference,sessionDirection,identityLabel,readPreference,riskLabel,sessionColumns,
  type SessionProfile,type SessionRow,type SessionSort,type SortPreference,type SessionFilter } from "@/lib/network-sessions";
import { Input } from "./ui/Input";

type Point = { time:number; rxBps:number|null; txBps:number|null; requests:number; bytes:number; known:number; client:number; server:number };
export type Report = { configured:true; name:string; device:string|null; end:number; step:number; lastSeen:number|null; heartbeat:string|null;
  flows?:{enabled:boolean;flowDNS:boolean;flowProcess:boolean;windows:number;tx:number|null;rx:number|null;omitted:number;skipped:number;last:string|null};
  agentId?:string; nodes?:{id:string;name:string;mode:string}[];
  seconds:number; rx:number; tx:number; drops:number|null; errors:number|null; latest:{rxBps:number;txBps:number;at:number}|null;
  points:Point[]; top:{host:string;bytes:number;requests:number}[] };
const muted = "text-xs text-slate-500 dark:text-slate-400";
const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const stamp = (t:number) => new Date(t).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});

function Timeline({ data,inspect }: { data: Report;inspect?:(p:Point)=>void }) {
  const [index,setIndex]=useState<number|null>(null);
  const rows=data.points;
  const selected=index===null ? rows.length-1 : Math.min(index,rows.length-1);
  const point=rows[selected];
  const height=Math.max(1,...rows.flatMap(r=>[r.rxBps||0,r.txBps||0]));
  const maxRequests=Math.max(1,...rows.map(p=>p.requests));
  const label=(p:Point)=>`${stamp(p.time)} 至 ${stamp(p.time+data.step).slice(-5)} · 入站 ${format(p.rxBps,true)} · 出站 ${format(p.txBps,true)} · ${p.requests} 次请求 · 5xx ${p.known?p.server:"—"}`;
  return <section className={panel+" space-y-4 p-4 sm:p-5"}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">网卡带宽与 API 请求</h3>
      <div className={muted}><span className="text-cyan-600 dark:text-cyan-300">■ 入站</span>　<span className="text-amber-600 dark:text-amber-300">■ 出站</span>　<span className="text-violet-500 dark:text-violet-300">■ 请求</span>　灰底表示网卡缺采</div>
    </div>
    <p className="text-xs tabular-nums leading-5">{label(point)}</p>
    <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2">
      <div className={muted+" flex flex-col justify-between text-right tabular-nums"}>
        <span>{format(height,true)}</span><span>{format(height/2,true)}</span><span>0</span>
      </div>
      <div className="relative flex h-36 border-y border-slate-200 dark:border-slate-700">
        <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-slate-200 dark:border-slate-700" />
        {rows.map((p,i)=><button key={i} title={label(p)} aria-label={label(p)} onClick={()=>{setIndex(i);if(p.server)inspect?.(p);}} onFocus={()=>setIndex(i)} onMouseEnter={()=>setIndex(i)}
          className={`relative flex min-w-0 flex-1 items-end justify-center ${p.rxBps===null?"bg-slate-400/10":""} ${selected===i?"bg-cyan-400/15 ring-1 ring-inset ring-cyan-500":""}`}>
          <span className="w-[40%] bg-cyan-500" style={{height:(p.rxBps||0)*100/height+"%"}} />
          <span className="w-[40%] bg-amber-400" style={{height:(p.txBps||0)*100/height+"%"}} />
        </button>)}
      </div>
      <div className={muted+" mt-3 flex flex-col justify-between text-right"}><span>{maxRequests} 次</span><span>0</span></div>
      <div className="mt-3 flex h-16 items-end border-y border-slate-200 dark:border-slate-700">
        {rows.map((p,i)=><button key={i} tabIndex={-1} aria-label={label(p)} onMouseEnter={()=>setIndex(i)} onClick={()=>{setIndex(i);if(p.server)inspect?.(p);}}
          className={`flex h-full min-w-0 flex-1 items-end justify-center ${selected===i?"bg-violet-500/20":""}`}>
          <span className="w-4/5 bg-violet-500/80" style={{height:p.requests*100/maxRequests+"%"}} />
        </button>)}
      </div>
      <div className={muted+" col-start-2 mt-2 flex justify-between"}><span>{stamp(rows[0].time)}</span><span>{stamp(data.end)}</span></div>
    </div>
    <p className={muted+" leading-5"}>北京时间，每格 {data.step/60000} 分钟。网卡按有效采样时长计算平均速率，API 按探针观测次数统计。点击柱形可查看同一时段。</p>
  </section>;
}

export function NetworkTab({sample,username="",onConfigure,agent="",setAgent}: {agent?:string;setAgent?:(id:string)=>void;onConfigure?:(id?:string)=>void;username?:string;sample?: (hours:number)=>Report}) {
  const [errors,inspect]=useState<ErrorWindow>();
  const [hours,setHours]=useState(1);
  const [update,refresh]=useState(0);
  const [data,setData]=useState<Report|null>(null);
  const [message,setMessage]=useState("");
  const [unconfigured,setUnconfigured]=useState(false);
  useEffect(()=>{
    const controller=new AbortController();
    async function load(){
      try {
        const r=sample ? sample(hours) : await apiFetch<Report|{configured:false}>(`/api/v1/network?hours=${hours}&agentId=${encodeURIComponent(agent)}`,{signal:controller.signal});
        if (controller.signal.aborted) return;
        setUnconfigured(!r.configured);
        setData(r.configured?r:null);
        setMessage(r.configured?"":"请部署统一 Agent 或绑定本机网卡采集器。");
      } catch {
        if(!controller.signal.aborted){setUnconfigured(false);setData(null);setMessage("读取网络指标失败，请稍后刷新。");}
      }
    }
    void load();
    const timer=setInterval(load,60000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[hours,update,sample,agent]);
  const online=!!data?.heartbeat && data.end-Date.parse(data.heartbeat)<120000;
  const sum=(key:"known"|"requests"|"client"|"server"|"bytes")=>data?.points.reduce((n,p)=>n+p[key],0)??0;
  const known=sum("known");
  function showErrors(point?:Point){
    if(!data?.agentId||sample)return;
    inspect({at:point?point.time+data.step:data.end,minutes:point?data.step/60000:data.step*data.points.length/60000,
      expected:point?point.server:sum("server"),agent:data.agentId,label:data.name});
  }
  return <div className="space-y-4 text-sm">
    {errors&&<ServerErrors scope={errors} close={()=>inspect(undefined)}/>}
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Radio className="h-4 w-4 text-cyan-600 dark:text-cyan-300"/>
        {setAgent && data?.nodes && data.nodes.length>1 ? <div className="w-60">
          <Select ariaLabel="网络采集节点" value={data.agentId??""} options={data.nodes.map(n=>({value:n.id,label:n.name}))}
            onChange={id=>{setData(null);setAgent(id);}}/>
        </div> : <b>{data?.name}</b>}
        {data?.device && <b>{data.device}</b>}
        {agent && !data && message && <button onClick={()=>setAgent?.("")}>返回默认节点</button>}
        {data && <span className={muted}>{data.latest?"网卡采样正常":"等待连续采样"} · {online?"探针在线":"探针心跳超时"} · {data.lastSeen?"采样于 "+stamp(data.lastSeen):"暂无样本"}</span>}
      </div>
      <div className="flex gap-1 text-xs">{[1,24,168].map(n=><button key={n} aria-pressed={n===hours} onClick={()=>{if(n!==hours){setData(null);setMessage("");setHours(n);}}}
        className={"rounded-lg px-3 py-2 "+(n===hours?"bg-cyan-700 text-white":"hover:bg-slate-400/10")}>{n===168?"7 天":n+" 小时"}</button>)}
        <button className="px-2" aria-label="刷新流量" onClick={()=>refresh(v=>v+1)}><RefreshCw className="h-4 w-4"/></button>
      </div>
    </div>
    {!sample && (unconfigured || (data && !data.flows)) && <details className={panel+" p-4"}>
      <summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">查看网络会话</summary>
      <p className="mt-3">网络会话需要 Linux 统一 Agent 0.5.0 或更高版本。请选择已部署的统一节点，或在 Agent 管理中完成部署并授权采集。</p>
      {onConfigure && <button className="mt-3 rounded-lg border px-3 py-2 text-xs" onClick={()=>onConfigure()}>前往 Agent 管理</button>}
    </details>}
    {!data?<p role="status" className={panel+" p-6"}>{message||"正在加载采样…"}</p>:<>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {([["最新入站",format(data.latest?.rxBps??null,true),"累计接收 "+format(data.seconds?data.rx:null)],
          ["最新出站",format(data.latest?.txBps??null,true),"累计发送 "+format(data.seconds?data.tx:null)],
          ["API 请求",sum("requests").toLocaleString(),"已记录状态码 "+known.toLocaleString()+" 次"],
          ["5xx 占比",known?(100*sum("server")/known).toFixed(2)+"%":"—",known?`4xx ${sum("client")} 次 · 5xx ${sum("server")} 次`:"尚无状态码样本"]
        ] as const).map(([key,n,note],i)=><section key={key} className={panel+" relative space-y-2 p-4 sm:p-5"}>
          <h3 className={muted+" flex items-center gap-2"}>{i===0?<ArrowDownLeft className="h-4 w-4 text-cyan-500"/>:i===1?<ArrowUpRight className="h-4 w-4 text-amber-500"/>:null}{key}{i===3&&data.agentId&&!sample&&<button onClick={()=>showErrors()} className="ml-auto text-cyan-700 after:absolute after:inset-0 dark:text-cyan-300">查看明细 ↗</button>}</h3>
          <strong className="block text-2xl tabular-nums">{n}</strong><p className={muted}>{note}</p>
        </section>)}
      </div>
      {data.flows && data.agentId && !sample && <Sessions nodeName={data.name} username={username} key={data.agentId+":"+hours} agentId={data.agentId} hours={hours} end={data.end}
        online={online} onConfigure={onConfigure} refresh={()=>refresh(v=>v+1)}
        api={sum("requests")?sum("bytes"):null} nic={data.seconds?data.tx:null} flows={data.flows}/>}
      <Timeline key={hours} data={data} inspect={sample?undefined:showErrors}/>
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <section className={panel+" flex min-w-0 flex-col gap-5 p-4 sm:p-5"}>
          <h3 className="font-semibold">API 响应量前五域名</h3>
          {!data.top.length ? <p className={muted+" my-auto py-4 text-center"}>时段内暂无 API 请求记录</p> : (
            <ol className="grid flex-1 grid-cols-2 content-evenly gap-5 tabular-nums sm:grid-cols-[minmax(0,1fr)_auto_auto]">
              {data.top.map(r=>(
                <li key={r.host} className="col-span-full grid grid-cols-subgrid items-baseline gap-y-2 leading-5">
                  <span className="col-span-full truncate font-medium sm:col-span-1" title={r.host}>{r.host}</span>
                  <span className={muted+" sm:text-right"}>{r.requests.toLocaleString("zh-CN")} 次</span>
                  <strong className="text-right font-semibold">{format(r.bytes)}</strong>
                  <div className="col-span-full h-1 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                    <div className="h-full rounded-full bg-violet-500" style={{width:r.bytes*100/Math.max(1,data.top[0].bytes)+"%"}}/>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
        <section className={panel+" space-y-4 p-4 sm:p-5"}><h3 className="font-semibold">采集覆盖</h3>
          <p>网卡有效时长 {(100*data.seconds/(hours*3600)).toFixed(1)}% · 丢弃 {data.seconds?data.drops??"—":"—"} · 错误 {data.seconds?data.errors??"—":"—"}</p>
          <p className={muted+" leading-5"}>网卡包含整机经过该接口的全部流量。API 仅统计已纳入行为分析的请求，响应字节合计 {format(sum("bytes"))}。两者无法直接相减推算数据外发量。</p>
          <p className={muted+" leading-5"}>按分钟更新，超过 150 秒的间隔留空。5xx 占比只使用已记录状态码的请求，未采集期间无法判定业务是否空闲。</p>
        </section>
      </div>
    </>}
  </div>;
}

const quickSorts=[
  ["risk","风险优先"],["tx","外发量优先"],["total","总流量优先"],["last","最新通信优先"],["unknown","未知通信优先"],
] as const;
const emptyFilter:SessionFilter={zone:"all",process:"",domain:"",businessId:""};
const columns=Object.keys(sessionColumns) as SessionSort[];
const clock=new Intl.DateTimeFormat("zh-CN",{timeZone:"Asia/Shanghai",hour:"2-digit",minute:"2-digit",second:"2-digit"});
const address=(ip:string,port:number)=>(ip.includes(":")?"["+ip+"]":ip)+":"+port;
type SessionWindow={listeners?:Record<number,string>;profiles?:Record<string,SessionProfile>;total:number;unfiltered:number;start:string;at:string;rows:SessionRow[];businesses:{id:string;name:string}[]};
function Sessions({nodeName,username,agentId,hours,end,api,nic,flows,online,onConfigure,refresh}:{
  nodeName:string;online:boolean;onConfigure?:(id:string)=>void;refresh:()=>void;username:string;agentId:string;hours:number;end:number;api:number|null;nic:number|null;flows:NonNullable<Report["flows"]>}){
  const storageKey="ocula.network.sort."+username;
  const [preference,choose]=useState(defaultPreference);
  const [storageError,setStorageError]=useState(false);
  const [filters,filter]=useState(emptyFilter);
  const [search,setSearch]=useState({process:"",domain:""});
  const [loading,setLoading]=useState(false);
  const [view,set]=useState<{index:number;end:number;count:number;page:number}>();
  const [current,show]=useState<SessionWindow|null>();
  const table=usePageHeight(!!current?.rows.length && current.total>50);
  const [error,fail]=useState("");
  useEffect(()=>{
    try{choose(readPreference(localStorage.getItem(storageKey)));}
    catch{setStorageError(true);}
  },[storageKey]);
  function reorder(next:SortPreference){
    choose(next);
    set(v=>v&&{...v,page:1});
    try{localStorage.setItem(storageKey,next.sort+":"+next.order);setStorageError(false);}
    catch{setStorageError(true);}
  }
  function changeFilter(next:Partial<SessionFilter>){
    filter(f=>({...f,...next}));
    set(v=>v&&{...v,page:1});
  }
  useEffect(()=>{
    if(search.process===filters.process&&search.domain===filters.domain)return;
    const timer=setTimeout(()=>changeFilter(search),300);
    return ()=>clearTimeout(timer);
  },[search,filters.process,filters.domain]);
  useEffect(()=>{
    if (view?.count===0 && flows.windows>0) set({index:0,end,count:flows.windows,page:1});
  },[view?.count,flows.windows,end]);
  useEffect(()=>{
    if (!view?.count) return;
    const c=new AbortController();
    setLoading(true);fail("");
    const q=new URLSearchParams({annotate:"1",agentId,hours:String(hours),end:String(view.end),index:String(view.index),page:String(view.page),...filters,...preference});
    apiFetch<{window:SessionWindow|null}>("/api/v1/network/sessions?"+q,{signal:c.signal})
      .then(r=>{
        if(c.signal.aborted)return;
        show(r.window);
        if(table.current)table.current.scrollTop=0;
      })
      .catch(e=>{if(!c.signal.aborted){show(undefined);fail(e instanceof Error?e.message:"读取会话失败");}})
      .finally(()=>{if(!c.signal.aborted)setLoading(false);});
    return ()=>c.abort();
  },[view,agentId,hours,filters,preference]);
  function cell(r:SessionRow,key:SessionSort){
    switch(key){
      case "risk":return r.risk?<span className={r.risk==="confirmed"?"text-rose-600 dark:text-rose-400":"text-amber-700 dark:text-amber-400"}>{riskLabel[r.risk]}</span>:"—";
      case "last":return r.last?clock.format(r.last):"—";
      case "remote":{
        const profile=current?.profiles?.[r.remote];
        const attribution=profile?[profile.location,profile.isp??"运营商未知",profile.provider!==profile.isp?profile.provider:null,
          profile.asn?"AS"+profile.asn:null].filter(Boolean).join(" · "):"";
        return <div className="space-y-1">
          <span className="font-mono">{address(r.remote,r.remotePort)}</span>
          <p className={muted+" max-w-64 whitespace-normal break-words leading-5"}>{r.self?"本机地址":r.internal?"内网对端":attribution||"归属地未知"}</p>
        </div>;
      }
      case "local":{
        const profile=current?.profiles?.[r.publicIp??r.local];
        const listener=r.direction==="in"&&r.protocol==="TCP"&&current?.listeners?.[r.localPort];
        return <div className="space-y-1">
          <p className="flex items-center gap-2"><span className="rounded bg-cyan-500/10 px-1.5 py-0.5 font-medium text-cyan-800 dark:text-cyan-300">本机</span>
            <span className="max-w-48 truncate font-medium" title={nodeName}>{nodeName}</span></p>
          <p className="font-mono">{address(r.local,r.localPort)}</p>
          {listener&&<p className={muted+" max-w-64 truncate"} title={listener}>配置入口 {listener}</p>}
          {r.publicIp&&<p className={muted}>映射公网 IP {r.publicIp}{profile?.provider&&" · "+profile.provider}</p>}
          {!r.publicIp&&profile&&<p className={muted}>{profile.location} · {profile.provider??profile.isp??"运营商未知"}</p>}
        </div>;
      }
      case "zone":return sessionDirection(r).zone;
      case "direction":{
        const {inbound,outbound,label,arrow}=sessionDirection(r);
        const color=r.self||r.internal?"text-emerald-700 dark:text-emerald-300":inbound?"text-cyan-700 dark:text-cyan-300":
          outbound?"text-amber-700 dark:text-amber-300":muted;
        return <div className={"text-center font-medium "+color}>
          <p>{label}</p><span aria-hidden className="block text-2xl leading-5">{arrow}</span>
        </div>;
      }
      case "tx":case "rx":return format(r[key]);
      case "total":return format(r.tx+r.rx);
      case "domain":return r.domain??(r.shared?"多个域名":r.domainHint?"候选 "+r.domainHint:"未知");
      case "process":return r.process??(r.processHint?"同连接 "+r.processHint:"未知");
      case "business":return r.business??"未关联";
      case "unknown":return identityLabel(r);
      case "mark":return <span className="inline-flex items-center gap-2"><Labels row={r}/><MarkButton target={{...r,agentId,port:r.remotePort}} refresh={()=>set(v=>v&&{...v,page:1})}/></span>;
      case "protocol":return r.protocol;
    }
  }
  const button="rounded-lg border px-3 py-2 text-xs hover:border-cyan-600 disabled:opacity-40";
  return <section className={panel+" space-y-4 p-4 sm:p-5"}>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h3 className="font-semibold">同一节点的流量对照</h3>
      <button className={button} aria-expanded={!!view} onClick={()=>{show(undefined);set(view?undefined:{index:0,end,count:flows.windows,page:1});}}>{view?"收起会话":"查看网络会话"}</button>
    </div>
    <div className="grid gap-4 sm:grid-cols-3">
      {([["API 响应量",api,"接口返回的业务字节"],["网卡发送总量",nic,"按有效采样时长估算"],
        ["会话外发量",flows.tx,flows.windows+" 个时间窗 · 入站 "+format(flows.rx)]] as const).map(([title,value,note])=>
        <div className="space-y-2 rounded-lg bg-slate-50 p-4 dark:bg-slate-950" key={title}>
          <p>{title}</p><strong className="block text-xl tabular-nums">{format(value)}</strong><p className={muted}>{note}</p>
        </div>)}
    </div>
    {onConfigure && <SessionSetupHint settings={flows} onConfigure={()=>onConfigure(agentId)}/>}
    <p className={muted+" leading-5"}>{flows.enabled && (!flows.last?"已授权，等待首个会话窗口。":"最近窗口结束于 "+stamp(Date.parse(flows.last))+"。")}
      按窗口结束时间统计，含内网与正常响应。仅凭流量增长无法判断外泄。0.5.1 起每窗最多保留 2,048 组明细，另有 {flows.omitted} 组仅计入总量，容量限制跳过 {flows.skipped} 个包。</p>
    {view && (!flows.enabled || !view.count) && <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-slate-50 p-4 dark:bg-slate-950">
      <p role="status">{!flows.enabled
        ? view.count?"采集已关闭，仍可查看所选时段的历史会话。":"当前节点未开启会话采集。请在采集设置中启用 HTTP 旁路并保存，再按需授权。"
        : online?"所选时段暂无会话。新开启后通常需等待 1 至 2 分钟，数据到达后会自动显示。也可扩大时间范围。":"节点离线，所选时段暂无会话。请检查 Agent 心跳，或扩大时间范围查看历史会话。"}</p>
      <div className="flex flex-wrap gap-2">
        {flows.enabled && <button className={button} onClick={refresh}>立即刷新</button>}
        {onConfigure && flows.enabled && flows.flowDNS && flows.flowProcess && <button className={button+" text-cyan-700 dark:text-cyan-300"} onClick={()=>onConfigure(agentId)}>前往采集设置</button>}
      </div>
    </div>}
    {view && view.count>0 && <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <button className={button} disabled={!view.index} onClick={()=>set({...view,page:1,index:view.index-1})}>较新</button>
        <span>{view.index+1} / {view.count}</span>
        <button className={button} disabled={view.index+1>=view.count} onClick={()=>set({...view,page:1,index:view.index+1})}>较早</button>
        <button className={button} disabled={!flows.windows} onClick={()=>set({index:0,end,count:flows.windows,page:1})}>回到最新窗口</button>
        <span role="status" className={muted}>{error || (loading?"正在读取…":current?stamp(Date.parse(current.start))+" 至 "+stamp(Date.parse(current.at))+" · 匹配 "+current.total+" / "+current.unfiltered+" 组通信":current===null?"该时间窗已过期":"")}</span>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {quickSorts.map(([sort,label])=>{
          const selected=preference.sort===sort&&preference.order==="desc";
          return <button key={sort} aria-pressed={selected} className={button+(selected?" border-cyan-600 bg-cyan-600/10 text-cyan-800 dark:text-cyan-300":"")}
            onClick={()=>reorder({sort,order:"desc"})}>{label}</button>;
        })}
        <span className={muted}>当前窗口 · {sessionColumns[preference.sort]}{preference.order==="desc"?"降序":"升序"}</span>
        {storageError&&<span className={muted}>浏览器未允许保存排序</span>}
      </div>
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-[1fr_2fr_2fr_2fr_auto]">
        <Select size="sm" ariaLabel="通信范围" value={filters.zone} onChange={zone=>changeFilter({zone})}
          options={[{value:"all",label:"全部范围"},{value:"inbound",label:"公网入站"},{value:"outbound",label:"公网出站"},
            {value:"public",label:"全部公网"},{value:"internal",label:"内网通信"},{value:"self",label:"本机通信"},{value:"unknown",label:"方向未知"}]}/>
        <Input size="sm" type="search" aria-label="筛选进程" placeholder="搜索进程名" maxLength={32} value={search.process} onChange={e=>setSearch({...search,process:e.target.value})}/>
        <Input size="sm" type="search" aria-label="筛选域名" placeholder="搜索关联域名" maxLength={253} value={search.domain} onChange={e=>setSearch({...search,domain:e.target.value})}/>
        <Select size="sm" ariaLabel="筛选业务系统" value={filters.businessId} onChange={businessId=>changeFilter({businessId})}
          options={[{value:"",label:"全部业务系统"},{value:"__none__",label:"未关联业务"},...(current?.businesses??[]).map(b=>({value:b.id,label:b.name}))]}/>
        <button className={button} onClick={()=>{setSearch({process:"",domain:""});changeFilter(emptyFilter);}}>清空筛选</button>
      </div>
      <details className={muted+" leading-5"}>
        <summary className="cursor-pointer">箭头从发起方指向接收方，收发量按本机统计。仅筛选和排序当前窗口。</summary>
        <p className="mt-2">本机指所选 Agent 所在服务器。TCP 依据握手，UDP 根据首包推测。相同时间窗内的本机地址及已核实的独享公网映射可用于识别本机通信，纯回环流量不在采集范围内。</p>
        <p>公网归属取自离线 IP 库，云厂商按运营商或机构名称识别。公网映射和端口配置入口仅供核对，无法证明本次请求经过该地址。业务取自生效标记，搜索包含域名候选和同连接进程提示。</p>
      </details>
      <p className={muted+" leading-5 empty:hidden"}>
        {preference.sort==="risk"&&" 外联按同节点、对端、协议、端口和重叠时间关联，已确认、待核实、人工关注依次优先。"}
        {preference.sort==="unknown"&&" 未标记或归属待查的通信优先，同组内优先显示缺少进程或域名的会话。"}</p>
      {current&&!current.total&&!loading&&<p className={muted+" py-6 text-center"}>当前窗口没有匹配的会话，可清空筛选或切换时间窗口。</p>}
      {!!current?.rows.length && <div ref={table} aria-busy={loading} className={(current.total>50?"h-96 ":"max-h-96 ")+"overflow-auto"+(loading?" opacity-50":"")}>
        <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
          <thead className="sticky top-0 z-10 bg-slate-50 dark:bg-slate-950"><tr>{columns.map(key=>{
            const active=preference.sort===key;
            const Icon=active?(preference.order==="asc"?ArrowUp:ArrowDown):ArrowUpDown;
            const order=active?(preference.order==="asc"?"desc":"asc"):["tx","rx","total","last","risk","unknown"].includes(key)?"desc":"asc";
            return <th key={key} aria-sort={active?(preference.order==="asc"?"ascending":"descending"):undefined}>
              <button className={"flex items-center gap-1 px-3 py-3 hover:text-cyan-600"+(key==="direction"?" mx-auto":"")+(active?" text-cyan-700 dark:text-cyan-300":"")}
                onClick={()=>reorder({sort:key,order})}>{sessionColumns[key]}<Icon size={13} aria-hidden/></button>
            </th>;
          })}</tr></thead>
          <tbody inert={loading}>{current.rows.map(r=><tr className="border-t border-slate-200 hover:bg-slate-400/5 dark:border-slate-800" key={r.session}>
            {columns.map(key=><td key={key} className="px-3 py-3">{cell(r,key)}</td>)}
          </tr>)}</tbody>
        </table>
      </div>}
      {current && current.total>50 && <Pagination compact page={view.page} total={current.total} pageSize={50} onPageChange={page=>set({...view,page})}/>}
    </div>}
  </section>;
}
