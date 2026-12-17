"use client";

import { useEffect, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, Radio, RefreshCw } from "lucide-react";
import { Select } from "./ui/Select";
import { apiFetch, formatTraffic as format } from "@/lib/ui-types";

type Point = { time:number; rxBps:number|null; txBps:number|null; requests:number; bytes:number; known:number; client:number; server:number };
export type Report = { configured:true; name:string; device:string|null; end:number; step:number; lastSeen:number|null; heartbeat:string|null;
  agentId?:string; nodes?:{id:string;name:string;mode:string}[];
  seconds:number; rx:number; tx:number; drops:number|null; errors:number|null; latest:{rxBps:number;txBps:number;at:number}|null;
  points:Point[]; top:{host:string;bytes:number;requests:number}[] };
const muted = "text-xs text-slate-500 dark:text-slate-400";
const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const stamp = (t:number) => new Date(t).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});

function Timeline({ data }: { data: Report }) {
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
        {rows.map((p,i)=><button key={i} title={label(p)} aria-label={label(p)} onClick={()=>setIndex(i)} onFocus={()=>setIndex(i)} onMouseEnter={()=>setIndex(i)}
          className={`relative flex min-w-0 flex-1 items-end justify-center ${p.rxBps===null?"bg-slate-400/10":""} ${selected===i?"bg-cyan-400/15 ring-1 ring-inset ring-cyan-500":""}`}>
          <span className="w-[40%] bg-cyan-500" style={{height:(p.rxBps||0)*100/height+"%"}} />
          <span className="w-[40%] bg-amber-400" style={{height:(p.txBps||0)*100/height+"%"}} />
        </button>)}
      </div>
      <div className={muted+" mt-3 flex flex-col justify-between text-right"}><span>{maxRequests} 次</span><span>0</span></div>
      <div className="mt-3 flex h-16 items-end border-y border-slate-200 dark:border-slate-700">
        {rows.map((p,i)=><button key={i} tabIndex={-1} aria-label={label(p)} onMouseEnter={()=>setIndex(i)} onClick={()=>setIndex(i)}
          className={`flex h-full min-w-0 flex-1 items-end justify-center ${selected===i?"bg-violet-500/20":""}`}>
          <span className="w-4/5 bg-violet-500/80" style={{height:p.requests*100/maxRequests+"%"}} />
        </button>)}
      </div>
      <div className={muted+" col-start-2 mt-2 flex justify-between"}><span>{stamp(rows[0].time)}</span><span>{stamp(data.end)}</span></div>
    </div>
    <p className={muted+" leading-5"}>北京时间，每格 {data.step/60000} 分钟。网卡按有效采样时长计算平均速率，API 按探针观测次数统计。点击柱形可查看同一时段。</p>
  </section>;
}

export function NetworkTab({sample}: {sample?: (hours:number)=>Report}) {
  const [agent,setAgent]=useState("");
  const [hours,setHours]=useState(1);
  const [update,refresh]=useState(0);
  const [data,setData]=useState<Report|null>(null);
  const [message,setMessage]=useState("");
  useEffect(()=>{
    const controller=new AbortController();
    async function load(){
      try {
        const r=sample ? sample(hours) : await apiFetch<Report|{configured:false}>(`/api/v1/network?hours=${hours}&agentId=${encodeURIComponent(agent)}`,{signal:controller.signal});
        if (controller.signal.aborted) return;
        setData(r.configured?r:null);
        setMessage(r.configured?"":"请部署统一 Agent 或绑定本机网卡采集器。");
      } catch {
        if(!controller.signal.aborted){setData(null);setMessage("读取网络指标失败，请稍后刷新。");}
      }
    }
    void load();
    const timer=setInterval(load,60000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[hours,update,sample,agent]);
  const online=!!data?.heartbeat && data.end-Date.parse(data.heartbeat)<120000;
  const sum=(key:"known"|"requests"|"client"|"server"|"bytes")=>data?.points.reduce((n,p)=>n+p[key],0)??0;
  const known=sum("known");
  return <div className="space-y-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Radio className="h-4 w-4 text-cyan-600 dark:text-cyan-300"/>
        {data?.nodes && data.nodes.length>1 ? <div className="w-60">
          <Select ariaLabel="网络采集节点" value={data.agentId??""} options={data.nodes.map(n=>({value:n.id,label:n.name}))}
            onChange={id=>{setData(null);setAgent(id);}}/>
        </div> : <b>{data?.name}</b>}
        {data?.device && <b>{data.device}</b>}
        {agent && !data && message && <button onClick={()=>setAgent("")}>返回默认节点</button>}
        {data && <span className={muted}>{data.latest?"网卡采样正常":"等待连续采样"} · {online?"探针在线":"探针心跳超时"} · {data.lastSeen?"采样于 "+stamp(data.lastSeen):"暂无样本"}</span>}
      </div>
      <div className="flex gap-1 text-xs">{[1,24,168].map(n=><button key={n} aria-pressed={n===hours} onClick={()=>{if(n!==hours){setData(null);setMessage("");setHours(n);}}}
        className={"rounded-lg px-3 py-2 "+(n===hours?"bg-cyan-700 text-white":"hover:bg-slate-400/10")}>{n===168?"7 天":n+" 小时"}</button>)}
        <button className="px-2" aria-label="刷新流量" onClick={()=>refresh(v=>v+1)}><RefreshCw className="h-4 w-4"/></button>
      </div>
    </div>
    {!data?<p role="status" className={panel+" p-6"}>{message||"正在加载采样…"}</p>:<>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {([["最新入站",format(data.latest?.rxBps??null,true),"累计接收 "+format(data.seconds?data.rx:null)],
          ["最新出站",format(data.latest?.txBps??null,true),"累计发送 "+format(data.seconds?data.tx:null)],
          ["API 请求",sum("requests").toLocaleString(),"已记录状态码 "+known.toLocaleString()+" 次"],
          ["5xx 占比",known?(100*sum("server")/known).toFixed(2)+"%":"—",known?`4xx ${sum("client")} 次 · 5xx ${sum("server")} 次`:"尚无状态码样本"]
        ] as const).map(([key,n,note],i)=><section key={key} className={panel+" space-y-2 p-4 sm:p-5"}>
          <h3 className={muted+" flex items-center gap-2"}>{i===0?<ArrowDownLeft className="h-4 w-4 text-cyan-500"/>:i===1?<ArrowUpRight className="h-4 w-4 text-amber-500"/>:null}{key}</h3>
          <strong className="block text-2xl tabular-nums">{n}</strong><p className={muted}>{note}</p>
        </section>)}
      </div>
      <Timeline key={hours} data={data}/>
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
