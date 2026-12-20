"use client";

import { useEffect, useState } from "react";
import { ChevronDown, CircleAlert, CircleCheck, RefreshCw } from "lucide-react";
import type { Quality } from "@/lib/collection-quality";
import { collectionScore } from "@/lib/collection-score";
import { apiFetch } from "@/lib/ui-types";
import { Pagination, PageViewport } from "./ui/Pagination";

const panel = "min-w-0 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-950";
const muted = "text-xs leading-5 text-slate-600 dark:text-slate-400";
const divider = "border-t border-slate-200 dark:border-slate-800";
const lines = "divide-y divide-slate-200 dark:divide-slate-800";
const summary = "flex cursor-pointer list-none flex-wrap items-center gap-2 text-sm font-semibold [&::-webkit-details-marker]:hidden";
const arrow = "ml-auto shrink-0 transition-transform group-open:rotate-180 motion-reduce:transition-none";
const good = "text-emerald-700 dark:text-emerald-400";
const caution = "text-amber-700 dark:text-amber-400";
const net: Record<string,string> = { off:"已关闭", starting:"启动中", running:"运行中", error:"异常" };
const num = (n: number) => n.toLocaleString("zh-CN");
const date = (t: Date | null) => t ? new Date(t).toLocaleString("zh-CN", {hour12:false}) : "未上报";
function percent(n: number, total: number) {
  if (!total) return "暂无请求";
  const value = n * 100 / total;
  if (n > 0 && value < 0.1) return "不足 0.1%";
  if (n < total && value > 99.9) return "超过 99.9%";
  return Number(value.toFixed(1)) + "%";
}

type Score = ReturnType<typeof collectionScore>;

function ScoreSummary({data, result}: {data: Quality; result: Score}) {
  const c = data.counts;
  const { score, grade, headline, advice, rows, waiting, issues } = result;
  const tone = score === null ? "text-slate-500" : score >= 90 ? good : score >= 75 ? caution : "text-rose-600 dark:text-rose-400";
  return <div className={panel}>
    <div className="grid items-center gap-6 xl:grid-cols-2">
      <div className="flex flex-col items-start gap-5 sm:flex-row sm:items-center">
        <div className="relative grid size-28 shrink-0 place-items-center self-center sm:size-32">
          <svg viewBox="0 0 100 100" aria-hidden="true" className="absolute inset-0 size-full -rotate-90 fill-none stroke-current">
            <circle cx="50" cy="50" r="45" strokeWidth="6" className="text-slate-100 dark:text-slate-800"/>
            {score !== null && <circle cx="50" cy="50" r="45" pathLength="100" strokeWidth="6" strokeLinecap="round"
              strokeDasharray={`${score} 100`} className={tone}/>}
          </svg>
          <div className="text-center">
            <span className={muted}>{waiting && score !== null ? "综合参考分" : "综合评分"}</span>
            <div className={"text-3xl font-semibold tracking-tight " + tone}>{score === null ? "—" : score}</div>
            <span className={muted}>满分 100</span>
          </div>
        </div>
        <div className="min-w-0 space-y-2">
          <div className={"flex items-center gap-2 font-semibold " + tone}>
            {score !== null && score >= 90 && !issues.length ? <CircleCheck size={16}/> : <CircleAlert size={16}/>}
            {grade}
            <span className={muted}>近 24 小时共 {num(c.total)} 次请求</span>
          </div>
          <h3 className="break-words text-lg font-semibold leading-7">{headline}</h3>
          <p className={muted}>{advice}</p>
        </div>
      </div>
      <div className="space-y-4">
        {rows.map(r => <div key={r.label}>
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
            <strong className="font-medium">{r.label}</strong>
            <span className={"min-w-0 flex-1 " + muted}>{!r.total ? r === rows[0] ? r.description : "暂无请求" :
              r === rows[0] ? r.description : r.count === r.total ? "全部已记录" : `已记录 ${num(r.count)} 次，占 ${percent(r.count,r.total)}`}</span>
            <span className="text-xs">{r.points === null ? "待判断" : <><b className={r.count < r.total ? caution : ""}>{r.points} 分</b><span className={muted}> / {r.weight} 分</span></>}</span>
          </div>
          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div className={"h-full rounded-full " + (r.count < r.total ? "bg-amber-500" : "bg-cyan-500")}
              style={{width: (r.total ? r.count * 100 / r.total : 0) + "%"}}/>
          </div>
        </div>)}
      </div>
    </div>
    <details className={divider + " group mt-5 pt-4"}>
      <summary className={summary}>评分怎么算？<ChevronDown className={arrow} size={16}/></summary>
      <div className={"mt-3 space-y-2 " + muted}>
        <p>综合分衡量当前节点的运行状态和已收到请求的记录质量。90 分及以上为良好，75 至不足 90 分为有待改善，低于 75 分需优先排查。</p>
        <p>节点运行按当前正常节点占可判断节点的比例计分，满分 40 分。等待上报的节点不参与计算。没有可判断的节点，或近 24 小时没有请求时，暂不计算总分。</p>
        <p>采集渠道、HTTP 状态码、来源 IP 各占 20 分。每项得分等于记录了该项的请求占比乘以 20，保留一位小数后相加。失败响应只要有状态码就得分。来源 IP 可能是网关。</p>
        <p>空闲接口、匿名访问和双渠道重合不扣分。评分无法判断完全未被采集的流量，也不能代表业务安全或可用率。</p>
        {rows.filter(r=>r.total && r.count < r.total).map(r=><p key={r.label}><b>{r.label}</b> · {r.advice}</p>)}
      </div>
    </details>
  </div>;
}

function Distribution({title,total,items,help}: {
  title:string; total:number; items:[string,number,string][]; help:string;
}) {
  return <div className={panel}>
    <h3 className="font-semibold">{title}</h3>
    <div className="my-4 flex h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800" aria-hidden="true">
      {!!total && items.map(([label,count,color])=><span key={label} className={color} style={{width:(100*count/total)+"%"}}/>)}
    </div>
    <dl className="space-y-3">{items.map(([label,count,color])=><div key={label} className="flex items-center justify-between gap-2">
      <dt className="flex items-center gap-2"><span className={"size-2 shrink-0 rounded-full "+color}/>{label}</dt>
      <dd className="text-right">{num(count)} 次 <span className={"inline-block min-w-16 "+muted}>{total ? percent(count,total) : "—"}</span></dd>
    </div>)}</dl>
    <p className={"mt-4 "+muted}>{help}</p>
  </div>;
}

function RequestDetails({data,sources}: {data:Quality;sources:Score["sources"]}) {
  const c=data.counts;
  const fields:[string,number,string][]=[
    ["来源 IP",c.ip,`可信代理还原 ${num(c.proxy)} 次，直接记录连接对端 ${num(c.peer)} 次，仅有上报地址 ${num(c.reported)} 次，依据未知 ${num(c.ip-c.peer-c.proxy-c.reported)} 次。连接对端可能是网关。`],
    ["HTTP 状态码",c.status,`能判断请求返回了什么状态。${num(c.total-c.status)} 次缺少状态码。`],
    ["客户端信息",c.ua,`请求带有 User-Agent 头。${num(c.total-c.ua-c.uaUnknown)} 次未发现该头，${num(c.uaUnknown)} 次采集来源未提供判断依据。`],
    ["身份标识",c.identity,`可通过凭据标识关联访问。${num(c.total-c.identity-c.identityUnknown)} 次未发现标识，${num(c.identityUnknown)} 次无法判断。匿名访问也可能是正常请求。`],
    ["可学习的正常访问",c.normal,"用于学习日常访问规律。旧版未分级、信息不全、待核实异常和非用户访问均不参与。"],
  ];
  return <>
    <div className="grid gap-4 lg:grid-cols-2">
      <Distribution title="请求从哪里采集？" total={c.total} items={[
        ["仅访问日志",sources.logs,"bg-cyan-500"],["仅 HTTP 旁路",sources.network,"bg-indigo-500"],
        ["日志和旁路都记录",sources.both,"bg-teal-500"],["渠道未记录",sources.unknown,"bg-slate-400"],
      ]} help={`日志来自服务器，旁路来自 Agent 观察到的 HTTP 流量。两边都看到的请求只算一次，共 ${num(c.total)} 次。`}/>
      <Distribution title="这些请求在做什么？" total={c.total} items={[
        ["用户访问",c.user,"bg-cyan-500"],["内部调用",c.internal,"bg-indigo-500"],["健康检查",c.health,"bg-teal-500"],
        ["第三方调用",c.partner,"bg-blue-500"],["自动化",c.automation,"bg-purple-500"],["机器人",c.bot,"bg-sky-500"],["扫描特征",c.scanner,"bg-orange-500"],
        ["定时任务",c.scheduled,"bg-amber-500"],["无法识别",c.unknown,"bg-slate-400"],
      ]} help="根据路径、请求头和客户端类别推测访问用途。信息不足时保留为无法识别，不影响评分。"/>
    </div>
    <details className={panel+" group"}>
      <summary className={summary}>请求里能看到哪些信息？<span className={muted}>来源、状态码、客户端、身份与行为基线</span><ChevronDown className={arrow} size={16}/></summary>
      {c.total ? <dl className={lines+" mt-3"}>{fields.map(([name,n,help])=>
        <div key={name} className="grid gap-x-4 gap-y-1 py-3 sm:grid-cols-[10rem_1fr]">
          <dt className="font-medium">{name}</dt>
          <dd><p>{num(c.total)} 次请求中有 {num(n)} 次 · {percent(n,c.total)}</p><p className={muted}>{help}</p></dd>
        </div>)}</dl> : <p className={muted+" mt-3"}>等待收到第一条请求后再判断字段完整性。</p>}
    </details>
  </>;
}

function NodeDetails({data}: {data:Quality}) {
  return <section className={panel}>
    <h3 className="font-semibold">节点现在运行正常吗？</h3>
    {!data.nodes.length && <p className={muted+" mt-3"}>未关联采集节点，无法判断是否断采。</p>}
    <div className={lines+" mt-2"}>
      {data.nodes.map(n=><details key={n.key} className="group py-3" open={n.state==="离线"||n.state==="需关注"}>
        <summary className={summary}>
          <span className={n.state==="正常"?good:caution}>{n.state}</span>
          <span className="break-all">{n.name}</span>
          <span className={muted+" font-normal"}>最近上报 {date(n.heartbeat)}</span>
          <ChevronDown className={arrow} size={16}/>
        </summary>
        <div className={muted+" mt-3 space-y-2"}>
          <p>{n.reason} · {n.host} · 旁路{net[n.network??""]??"状态未知"} · 累计捕获 {n.captured==null?"未知":num(n.captured)+" 次"}</p>
          <p>当前排队 {n.counters?.queued??"未知"} 条 · 累计丢弃 {n.counters?.droppedCount??"未知"} 条 · 发送失败 {n.counters?.failedBatches??"未知"} 批</p>
          <p>心跳时差{n.clockDelta===null?"未知":n.clockDelta===0?"小于 1 秒":`约 ${Math.abs(n.clockDelta)} 秒，节点时间比接收端${n.clockDelta>0?"快":"慢"}`}。时差包含传输延迟，持续偏大时请检查两端时钟。</p>
          {n.logs?.map((l,i)=><p key={i} className={divider+" pt-2"}>
            日志源 {i+1} · {l.state} · 已确认 {l.confirmed??"未知"} 行，跳过 {l.skipped??"未知"} 行，重试 {l.retries??"未知"} 次。
            {l.failures!=null&&l.oversized!=null?`跳过的记录中有 ${l.failures} 行解析或校验失败，${l.oversized} 行过长。`:"当前节点未区分跳过原因。"}
          </p>)}
        </div>
      </details>)}
      {data.hosts.map((h,i)=><p key={i} className="py-3">{h.name} · SSH · {h.state}</p>)}
    </div>
    <p className={muted}>展开节点查看详情。累计值从节点本次启动时开始计算，可能包含其他业务。</p>
    {data.counts.future>0&&<p className={caution+" mt-2 text-xs"}>另有 {num(data.counts.future)} 条记录的时间晚于当前时间，已从统计中排除。</p>}
  </section>;
}

function Coverage({data,turn}: {data:Quality;turn:(page:number)=>void}) {
  const missing=data.expected.filter(p=>!data.observed.includes(p));
  return <section className={panel+" space-y-4"}>
    <h3 className="font-semibold">哪些接口和端口有请求？</h3>
    <div className="space-y-2 leading-6">
      <p>{data.known ? <>已归属的 {num(data.known)} 个 API 中，<b>{num(data.active)} 个有请求</b>，{num(data.known-data.active)} 个未见请求。</> : "还没有归属到该业务的 API，暂时无法计算覆盖范围。"}</p>
      <p>{data.expected.length ? `已登记端口 ${data.expected.join("、")}。`+(missing.length?`端口 ${missing.join("、")} 未见请求。`:"全部登记端口都有请求。") : "没有登记预期端口，无法判断端口是否全部覆盖。"}
        {data.observed.length>0&&` 观测到的端口为 ${data.observed.join("、")}。`}</p>
      <p className={muted}>协议检查 · {data.monitors.map(m=>m.kind+" "+m.host+":"+m.port+(m.paused?"（暂停）":"")).join("，")||"未登记"}。仅凭后端端口无法判断外部连接是否加密。</p>
    </div>
    {data.total>0&&<>
      <div className={divider+" pt-4"}>
        <p className="font-medium">按端口拆开查看 · {num(data.total)} 个入口中有 {num(data.covered)} 个收到请求</p>
        <p className={muted}>同一个 API 可以对应多个入口。优先显示未见请求的入口，低频接口可能只是暂时无人访问。</p>
      </div>
      <PageViewport compact page={data.page} pageSize={data.pageSize} total={data.total} className={lines}>
        {data.items.map(e=><div key={e.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
          <span className="min-w-0 break-all"><b>{e.method}</b> {e.host}{e.port?":"+e.port:"（端口未知）"}{e.path}</span>
          <span className={muted}>{e.sample?`${num(e.sample.total)} 次 · ${[e.sample.logs&&"日志",e.sample.network&&"旁路"].filter(Boolean).join(" + ")||"渠道未知"} · 最后一次 ${date(e.sample.last)}`:"近 24 小时未见请求"}</span>
        </div>)}
      </PageViewport>
      <Pagination compact page={data.page} total={data.total} pageSize={data.pageSize} onPageChange={turn}/>
    </>}
  </section>;
}

export function CollectionQuality({id}:{id:string}) {
  const [data,set]=useState<Quality>();
  const [page,turn]=useState(1);
  const [revision,refresh]=useState(0);
  const [error,fail]=useState("");
  const [loading,setLoading]=useState(true);
  useEffect(()=>{
    const c=new AbortController();
    setLoading(true);
    fail("");
    apiFetch<Quality>("/api/v1/businesses/quality?"+new URLSearchParams({id,page:String(page)}),{signal:c.signal})
      .then(q=>{if(!c.signal.aborted)set(q);})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"采集质量读取失败");})
      .finally(()=>{if(!c.signal.aborted)setLoading(false);});
    return ()=>c.abort();
  },[id,page,revision]);
  const result=data && collectionScore(data.counts,data.nodes);
  return <section className="space-y-4" aria-busy={loading}>
    <div className="flex flex-wrap items-center gap-3">
      <strong>采集质量 · 近 24 小时</strong>
      <span className={muted}>{data?date(data.since)+" 至 "+date(data.at):loading?"读取中…":""}</span>
      <button disabled={loading} onClick={()=>refresh(x=>x+1)}
        className="ml-auto inline-flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs hover:bg-slate-400/10 disabled:opacity-60 dark:border-slate-800">
        <RefreshCw size={14} className={loading?"motion-safe:animate-spin":""}/>刷新
      </button>
    </div>
    {error&&<p role="alert" className="text-rose-500">{error}{data&&"。当前保留上次读取的结果。"}</p>}
    {data&&result&&<>
      <ScoreSummary data={data} result={result}/>
      <RequestDetails data={data} sources={result.sources}/>
      <NodeDetails data={data}/>
      <Coverage data={data} turn={turn}/>
    </>}
  </section>;
}
