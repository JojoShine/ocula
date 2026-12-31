"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState,type ReactNode} from "react";
import {ArrowRight, Globe2, Network, Server, ShieldCheck, X} from "lucide-react";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import type {Trace} from "@/lib/attack-trace";

type Profile={location:string;isp?:string;asn?:number};
type Detail={
  sourceIp:string|null;sourceBasis:string;profile:Profile;forwardedProfile:Profile;trace:Trace;
  agent?:{name:string;mode:string};business?:string;assignment:string;hosts:string[];
  incidentId?:string;factId?:string;
};
type Props={
  id:string;title:string;time:string;host:string;rule:string;method:string;path:string;status:number;
  result:string;reason:string;coverage:string;sourceKind:string;
  close:()=>void;source:()=>void;target:()=>void;
  onFact:(id:string)=>void;onIncident:(id:string)=>void;
};
const labels:Record<string,string>={peer:"直连对端",proxy:"可信代理解析",reported:"采集上报 · 未验证",unknown:"来源未知",expired:"链路已过期"};
export function basis(value:string) {
  return value?.split(",").map(k=>labels[k]??"未知").join(" / ");
}
function client(ua:string) {
  const agent=[[/Edg\//i,"Edge"],[/Chrome\//i,"Chrome"],[/Firefox\//i,"Firefox"],[/Safari\//i,"Safari"],[/python-requests/i,"Python Requests"],[/curl\//i,"curl"],[/Go-http-client/i,"Go HTTP"] ] as const;
  const os=ua.match(/Android|iPhone|iPad|Windows|Mac OS X|Linux/i)?.[0];
  return [agent.find(([pattern])=>pattern.test(ua))?.[1],os].filter(Boolean).join(" · ");
}
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const link="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-300";
function Field({name,children}:{name:string;children:ReactNode}) {
  return <div className="grid grid-cols-[5.25rem_minmax(0,1fr)] gap-2 text-xs leading-5 sm:grid-cols-[6.25rem_minmax(0,1fr)] sm:text-sm sm:leading-6">
    <dt className={muted}>{name}</dt><dd className="whitespace-pre-wrap break-all">{children??"未采集"}</dd>
  </div>;
}
function Hop({icon:Icon,title,children}:{icon:typeof Network;title:string;children:ReactNode}) {
  return <section className="relative space-y-2 pb-6 pl-9 last:pb-0">
    <span className="absolute left-0 top-0 rounded-full bg-cyan-50 p-1.5 text-cyan-700 dark:bg-cyan-950 dark:text-cyan-300"><Icon size={16}/></span>
    <h3 className="text-sm font-semibold">{title}</h3>
    <dl className="space-y-1.5">{children}</dl>
  </section>;
}
export function AttackTraceDrawer(p:Props) {
  const ref=useRef<HTMLDialogElement>(null);
  const [data,setData]=useState<Detail>();
  const [failed,fail]=useState(false);
  useEffect(()=>{
    const el=ref.current!;
    el.showModal();
    const c=new AbortController();
    apiFetch<Detail>("/api/v1/attack-events?id="+encodeURIComponent(p.id),{signal:c.signal})
      .then(v=>{if(!c.signal.aborted)setData(v);}).catch(()=>{if(!c.signal.aborted)fail(true);});
    return ()=>{c.abort();el.close();};
  },[p.id]);
  const t=data?.trace??{};
  return <dialog ref={ref} aria-label="访问链路" onCancel={p.close}
    onClick={e=>{if(e.target===e.currentTarget)p.close();}}
    className="fixed inset-y-0 left-auto right-0 m-0 h-dvh max-h-none w-full max-w-2xl overflow-hidden bg-white p-0 text-slate-900 shadow-2xl backdrop:bg-slate-950/60 dark:bg-slate-900 dark:text-slate-100">
    <div className="flex h-full flex-col">
      <header className="flex shrink-0 items-center justify-between border-b border-slate-200 p-4 dark:border-slate-800">
        <div><h2 className="font-semibold">访问链路</h2><p className={muted+" mt-1"}>{p.title} · {formatDateTime(p.time)}</p></div>
        <button aria-label="关闭访问链路" onClick={p.close} className="rounded-lg p-2 hover:bg-slate-400/10"><X size={18}/></button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4 sm:p-6">
        {failed && <p role="alert">链路读取失败，请关闭后重试。</p>}
        {!data && !failed && <p role="status">正在读取访问链路…</p>}
        {data && <>
          {!t.targetIp && !t.peerIp && <p className={muted+" mb-5"}>仅展示已记录的信息，无法确认完整的中间节点。</p>}
          <div className="relative before:absolute before:bottom-8 before:left-[13px] before:top-3 before:border-l before:border-slate-200 dark:before:border-slate-700">
            <Hop icon={Globe2} title="访问来源">
              <Field name={basis(data.sourceBasis)}><button onClick={p.source} className={link}>{data.sourceIp||"查看来源分组"}<ArrowRight size={13}/></button></Field>
              {data.sourceIp && <Field name="IP 归属">{[data.profile.location,data.profile.isp,data.profile.asn?"AS"+data.profile.asn:""].filter(Boolean).join(" · ")}</Field>}
              <Field name="User-Agent">{t.userAgent||null}</Field>
              {t.userAgent && client(t.userAgent) && <Field name="客户端推测">{client(t.userAgent)}</Field>}
            </Hop>
            <Hop icon={Network} title="转发与采集">
              <Field name="直连 IP">{t.peerIp}</Field>
              <Field name="X-Forwarded-For">{t.invalid?"无效或过长":t.forwarded?.join(" → ")||null}</Field>
              <Field name="X-Real-IP">{t.realIp}</Field>
              {(t.forwarded?.length||t.realIp) ? <Field name="转发声明">{data.forwardedProfile.location} · {data.sourceBasis==="proxy"?"仅信任已配置的代理跳点":"未验证，不作为真实来源"}</Field>:null}
              <Field name="采集节点">{data.agent?data.agent.name+" · "+data.agent.mode:p.sourceKind}</Field>
            </Hop>
            <Hop icon={Server} title="请求目标">
              <Field name="访问地址"><button onClick={p.target} className={link+" break-all text-left"}>{p.host}<ArrowRight size={13}/></button></Field>
              <Field name="观测目标 IP">{t.targetIp}</Field>
              <Field name="观测端口">{t.targetPort}</Field>
              <Field name="当前业务">{data.business||"未归属"} · {data.assignment}</Field>
              {data.hosts.length>0 && <Field name="业务关联主机">{data.hosts.join("、")}（仅表示关联）</Field>}
              <Field name="请求路径"><code>{p.method} {p.path}{t.query?.length?"?"+t.query.map(k=>k+"=***").join("&"):""}</code></Field>
              <Field name="请求头名称">{t.headers?.join("、")||null}</Field>
              <Field name="请求体结构">{t.body==="empty"?"空":t.body==="omitted"?"已省略":t.body}</Field>
              {t.requestType && <Field name="请求类型">{t.requestType}</Field>}
            </Hop>
            <Hop icon={ShieldCheck} title="响应与判定">
              <Field name="响应">HTTP {p.status} {t.responseType} {t.responseBytes!=null && " · "+t.responseBytes+" B"}</Field>
              <Field name="观测耗时">{t.durationMs!=null?t.durationMs+" ms":null}</Field>
              <Field name="响应字段">{t.responseKeys?.join("、")||null}</Field>
              <Field name="判定结果">{p.result} · {p.reason}</Field>
              <Field name="证据覆盖">{p.coverage}</Field>
              <Field name="命中规则">{p.rule}</Field>
              <Field name="命中位置">{t.locations?.join("、")||null}</Field>
              {t.visitId&&<Field name="关联访问"><RequestPath visit={t.visitId}/></Field>}
              <Field name="Request ID">{t.requestId}</Field>
              <Field name="Trace ID">{t.traceId}</Field>
              {t.captureId && <Field name="采集请求 ID">{t.captureId}</Field>}
              <Field name="记录 ID">{p.id}</Field>
            </Hop>
          </div>
        </>}
      </div>
      <footer className="flex flex-wrap gap-4 border-t border-slate-200 p-4 dark:border-slate-800">
        <button className={link} onClick={p.source}>追溯来源<ArrowRight size={13}/></button>
        <button className={link} onClick={p.target}>追溯目标<ArrowRight size={13}/></button>
        {data?.factId && <button className={link} onClick={()=>p.onFact(data.factId!)}>查看风险证据</button>}
        {data?.incidentId && <button className={link} onClick={()=>p.onIncident(data.incidentId!)}>关联事件</button>}
      </footer>
    </div>
  </dialog>;
}
