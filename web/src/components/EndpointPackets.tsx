"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState} from "react";
import {healthEndpoint} from "@/lib/endpoint-kind";
import {missingLabels} from "@/lib/packet-state";
import type {PacketStatus} from "@/lib/packet-coverage";
import {X} from "lucide-react";
import {apiFetch,AUTH_TYPE_LABEL,formatDateTime,type RawHttpPacketDTO} from "@/lib/ui-types";
import {useReadOnly} from "@/lib/read-only";
import {RequestPacketView} from "./RequestPacketView";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";

const tabs={packets:"留存报文",samples:"普通采样",evidence:"风险证据",visits:"访问记录"};
const labels={packet:"脱敏报文",fields:"业务字段",...missingLabels};
type View=keyof typeof tabs;
type Row={passwordCheck?:string|null;id:string;occurredAt:string;httpStatus:number|null;endpoint:{observedPort:number}}&(
  {observedBy:string[];trafficClass:string;backendPath?:string|null;backendPort?:number|null;link?:{id:string;expiresAt?:string|null;rule:string;authType:string;agent:{name:string}|null;fullRaw?:boolean};bytes:number;sensitive:number;incomplete:boolean}|
  {state:keyof typeof labels;authType:string;rule:string;agent:{name:string}|null;expiresAt?:string;fullRaw?:boolean;
   request?:RequestSummary});
type RequestSummary={headerKeys?:string[];queryKeys?:string[];bodyPreview?:{shape?:string}};
type Results={view:View;filtered?:number;linked?:boolean;page:number;pageSize?:number;counts:Record<View,number>;rows:Row[]};
type Packet={packet:RawHttpPacketDTO;expiresAt:string|null;request?:RequestSummary};
type Props={initialVisits?:boolean;compareFact?:string;endpoint:{host?:string;packet?:PacketStatus;id:string;method:string;normalizedPath:string};close:()=>void};
const control="rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium disabled:opacity-50 dark:border-slate-700 aria-pressed:border-cyan-500 aria-pressed:text-cyan-600 dark:aria-pressed:text-cyan-400";
const muted="text-slate-500 dark:text-slate-400";

function ProxySummary({packet,path,available}:{packet:PacketStatus;path:string;available:boolean}){
  const proxy=packet.proxy;
  if(!proxy)return null;
  const items=[
    ["访问日志",proxy.logs?"已采集":"未观测"],
    ["网络采集",proxy.network],
    ["报文授权",proxy.authorization],
    ["普通采样",proxy.sample?"已开启":"未开启"],
    ["报文状态",available?"有报文":packet.status==="waiting"?(proxy.observed?"等待采样":"等待新业务请求"):"暂无报文"],
  ];
  return <section aria-label="反向代理链路" className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <strong className="text-sm">反向代理链路</strong>
      <span className={proxy.observed?"text-emerald-700 dark:text-emerald-400":muted}>
        {proxy.observed?"访问记录已命中映射":"按配置展示 · 尚未观测到映射命中"}
      </span>
    </div>
    <div className="grid gap-2 sm:grid-cols-[1fr_auto_1fr] sm:items-center">
      <div className="min-w-0"><span className={muted}>{proxy.entry.includes("://")?"外部入口 · 监控配置":"外部入口 · 端口未指定"}</span>
        <code className="block break-all">{proxy.entry}<span className="block sm:inline">{path}</span></code></div>
      <span aria-hidden className="w-fit rotate-90 text-base text-cyan-600 sm:rotate-0">→</span>
      <div className="min-w-0"><span className={muted}>后端端口 {proxy.port}</span>
        <code className="block break-all">{proxy.path}</code></div>
    </div>
    <dl className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-3 dark:border-slate-800 sm:grid-cols-5">
      {items.map(([label,value])=><div key={label}><dt className={muted}>{label}</dt><dd className="mt-1 font-medium">{value}</dd></div>)}
    </dl>
  </section>;
}

function PasswordCheck({status}:{status?:string|null}){
  const labels:Record<string,string>={common:"命中常见弱口令词典",short:"过短（少于 8 个字符）",
    unknown:"字段为空、已遮蔽或格式无法判断",unflagged:"未命中词典和长度规则，强度仍需核实"};
  if(!status||!Object.hasOwn(labels,status))return null;
  return <p className="rounded-lg bg-amber-500/10 p-3 text-amber-700 dark:text-amber-400">
    密码检查 · {labels[status]}。采集点看到了 HTTP 请求，无法据此推断外部 HTTPS、密码存储方式或注册是否成功。仅保留判断结果。
  </p>;
}

export function PacketDetail({row,url,endpoint}:{row:Row;url:string;endpoint:Props["endpoint"]}){
  if("observedBy" in row && row.link){
    row={...row.link,expiresAt:row.link.expiresAt??undefined,state:"packet",request:{},endpoint:row.endpoint,
      passwordCheck:row.passwordCheck,occurredAt:row.occurredAt,httpStatus:row.httpStatus};
  }
  if("observedBy" in row)return <div className="space-y-2">
    <p>{endpoint.method} {endpoint.normalizedPath} · HTTP {row.httpStatus??"—"} · 响应 {row.bytes.toLocaleString()} B</p>
    <PasswordCheck status={row.passwordCheck}/>
    <p>高敏字段命中 {row.sensitive} 次 · {row.incomplete?"采集不完整":"访问摘要"}</p>
    <p className={muted}>{row.observedBy.includes("network")?"本次访问没有可关联的有效报文，可能未采样、未配对或已过期。":"本次仅有访问摘要，日志没有提供请求和响应正文。"}</p>
  </div>;
  const preferRaw=Boolean(row.fullRaw||row.id.startsWith("visit_")||row.id.startsWith("err5xx_"));
  return <EndpointSnapshot key={row.id} row={row} url={url} endpoint={endpoint} preferRaw={preferRaw}/>;
}

export function EndpointSnapshot({row,url,endpoint,preferRaw=false}:{row:Extract<Row,{state:string}>;url:string;endpoint:Props["endpoint"];preferRaw?:boolean}){
  const readOnly=useReadOnly();
  const is5xx=(row.httpStatus??0)>=500&&(row.httpStatus??0)<=599;
  const fullRaw=Boolean(row.fullRaw||row.id.startsWith("err5xx_")||row.id.startsWith("visit_"));
  const canRaw=fullRaw||is5xx;
  const initialMode:"masked"|"raw"=!readOnly&&preferRaw&&canRaw?"raw":"masked";
  const [plain,setPlain]=useState<Packet>(),[preview,remember]=useState<Packet>(),[busy,wait]=useState(false),[error,fail]=useState("");
  const [mode,changeMode]=useState<"masked"|"business"|"personal"|"raw">(initialMode);
  const [summary,setSummary]=useState<RequestSummary>();
  const business=mode!=="masked";
  const isRawMode=mode==="raw";
  const shown=business?plain:preview;
  const paired=row.state==="packet";
  useEffect(()=>{
    if(readOnly)return;
    if(!business&&(paired?preview:summary))return;
    const c=new AbortController();
    wait(true);fail("");
    if(!paired && !business){
      apiFetch<{request:RequestSummary}>(url+"?evidenceId="+encodeURIComponent(row.id),{cache:"no-store",signal:c.signal})
        .then(r=>{if(!c.signal.aborted)setSummary(r.request);})
        .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"摘要读取失败");})
        .finally(()=>{if(!c.signal.aborted)wait(false);});
      return ()=>c.abort();
    }
    apiFetch<Packet>(url,{method:"POST",cache:"no-store",signal:c.signal,
      body:JSON.stringify({evidenceId:row.id,mode})})
      .then(p=>{if(!c.signal.aborted){wait(false);if(business)setPlain(p);else remember(p);}})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"报文读取失败");})
      .finally(()=>{if(!c.signal.aborted)wait(false);});
    return ()=>c.abort();
  },[readOnly,url,row.id,paired,business,mode,preview,summary]);
  const request=preview?.request??summary??row.request??{};
  useEffect(()=>{
    if(!business)return;
    const hide=()=>{
      setPlain(undefined);changeMode("masked");fail("");wait(false);
    };
    const hidden=()=>{if(document.hidden&&business)hide();};
    const left=shown?.expiresAt?Date.parse(shown.expiresAt)-Date.now():Infinity;
    const timeout=isRawMode?300000:60000;
    const ms=Math.min(left,timeout);
    const timer=window.setTimeout(hide,Math.max(0,ms));
    document.addEventListener("visibilitychange",hidden);
    return ()=>{window.clearTimeout(timer);document.removeEventListener("visibilitychange",hidden);};
  },[business,isRawMode,shown]);
  const credential=/password|passwd|pwd|token|cookie|authorization|secret|session|api[-_]?key|openid|jwt/i;
  const locations=[["请求头",request.headerKeys?.join(" ")],["查询参数",request.queryKeys?.join(" ")||preview?.packet.queryString],
    ["请求体",request.bodyPreview?.shape||preview?.packet.requestBody]].filter(([,value])=>value&&credential.test(value)).map(([label])=>label);
  const available=paired||row.state==="fields";
  if(readOnly){
    return <div className="space-y-2">
      <p className="break-all">{row.rule} · {row.agent?.name??"历史节点"} · {AUTH_TYPE_LABEL[row.authType]??row.authType}</p>
      <p className={muted}>当前为只读账号，查看完整请求/响应报文仅限管理员（查看行为将记录审计日志）。</p>
    </div>;
  }
  return <div className="space-y-3">
    <p className="break-all">{row.rule} · {row.agent?.name??"历史节点"} · {AUTH_TYPE_LABEL[row.authType]??row.authType}</p>
    <PasswordCheck status={row.passwordCheck}/>
    {!!locations.length&&<p className={muted}>凭据相关字段名出现在{locations.join("、")}。仅凭字段名无法判断密码强度或是否加密。</p>}
    {available?<div className="flex flex-wrap items-center gap-3">
      {canRaw&&<button className={control} aria-pressed={isRawMode} disabled={busy&&!isRawMode} onClick={()=>{
        setPlain(undefined);fail("");wait(false);changeMode(isRawMode?"masked":"raw");
      }}>{isRawMode?"隐藏完整正文":is5xx?"查看完整正文（排障）":"查看完整明文"}</button>}
      {!fullRaw&&<button className={control} aria-pressed={business&&!isRawMode} disabled={busy&&!business} onClick={()=>{
        setPlain(undefined);fail("");wait(false);changeMode(business&&!isRawMode?"masked":"business");
      }}>{business&&!isRawMode?"隐藏明文":"查看业务明文"}</button>}
      {!fullRaw&&paired&&!busy&&mode!=="personal"&&<button className={control} onClick={()=>{
        setPlain(undefined);fail("");changeMode("personal");
      }}>查看敏感业务字段</button>}
      <span className={muted}>
        {isRawMode
          ?"完整明文报文（含原始请求头与完整请求/响应正文）· 仅管理员可见 · 查看留审计 · 5 分钟后自动隐藏"
          :fullRaw
            ?"已加密留存完整明文报文，仅管理员可查看，查看留审计"
            :(paired?"可能包含手机号、身份证号和订单编号，仅限授权排查。":"仅显示允许的业务字段。")+"查看留审计 · 60 秒后隐藏"}
        {row.expiresAt&&" · 保留至 "+formatDateTime(row.expiresAt)}
      </span>
    </div>:<p className={muted}>{!available && labels[row.state]}。以下为已记录的脱敏结构。</p>}
    {busy&&<p>正在读取报文…</p>}
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    {!busy&&!error&&<RequestPacketView method={endpoint.method} path={endpoint.normalizedPath} httpStatus={row.httpStatus??undefined}
      request={request} rawPacket={paired?shown?.packet:null} maskedPacket={paired&&!business}
      filteredPacket={paired&&business&&!isRawMode} businessPacket={!paired?shown?.packet:null}/> }
  </div>;
}

export function EndpointPackets({endpoint,close,compareFact,initialVisits}:Props){
  const dialog=useRef<HTMLDialogElement>(null);
  const url="/api/v1/endpoints/"+encodeURIComponent(endpoint.id)+"/packets";
  const [query,change]=useState(compareFact?"?view=samples&page=1&pageSize=10":initialVisits?"?view=visits&page=1&pageSize=10":"?page=1&pageSize=10");
  const qs=new URLSearchParams(query);
  const page=Number(qs.get("page")||1);
  const pageSize=Number(qs.get("pageSize")||10);
  const [data,set,paging]=usePageData<Results>(page,url,compareFact,qs.get("view")||"",qs.get("linked")||"",pageSize);
  const [selected,pick]=useState(""),[error,fail]=useState("");
  useEffect(()=>{
    const el=dialog.current!;
    el.showModal();
    return ()=>el.close();
  },[]);
  useEffect(()=>{
    const c=new AbortController();
    pick("");fail("");
    apiFetch<Results>(url+query+(compareFact?"&otherThan="+encodeURIComponent(compareFact):""),{signal:c.signal,cache:"no-store"}).then(r=>{if(!c.signal.aborted)set(r);})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"查询失败");});
    return ()=>c.abort();
  },[query,url,compareFact]);
  const load=(view:View,nextPage=1,linked=false,nextSize=pageSize)=>{
    pick("");
    change("?view="+view+"&page="+nextPage+"&pageSize="+nextSize+(linked?"&linked=1":""));
    if(view!==data?.view || linked!==!!data?.linked || nextSize!==pageSize){
      set(undefined);
      dialog.current?.scrollTo(0,0);
    }
  };
  return <dialog ref={dialog} aria-label="接口报文" onCancel={close}
    className="m-auto max-h-[90dvh] w-full max-w-4xl overflow-auto rounded-xl border border-slate-200 bg-white p-0 text-sm text-slate-900 backdrop:bg-black/50 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
    <div className="sticky top-0 z-10 space-y-3 border-b border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-950">
      <div className="flex items-center justify-between gap-3">
        <strong className="break-all">接口报文 · {endpoint.host&&endpoint.host+" · "}{endpoint.method} {endpoint.normalizedPath}</strong>
        <button aria-label="关闭报文" className={control} onClick={close}><X size={16}/></button>
      </div>
      {compareFact&&<p className="text-xs text-amber-700 dark:text-amber-400">同接口其他样本 · 非本次请求，仅供对照。请核对时间、状态码和观测端口。</p>}
      {data&&!compareFact&&<div className="flex flex-wrap gap-2">{(Object.keys(tabs) as View[]).map(v=>
        <button key={v} className={control} aria-pressed={data.view===v} onClick={()=>load(v)}>{tabs[v]} {data.counts[v]}</button>)}</div>}
    </div>
    <div className="space-y-3 p-4 text-xs leading-relaxed">
      {error?<p role="alert" className="text-rose-500">{error}</p>:!data?<p>正在读取记录…</p>:<>
        {endpoint.packet&&<ProxySummary packet={endpoint.packet} path={endpoint.normalizedPath} available={data.counts.samples+data.counts.packets>0}/>}
        {endpoint.packet&&endpoint.packet.status!=="ready"&&data.counts.samples+data.counts.packets===0&&<p>{endpoint.packet.reason}</p>}
        <p className={muted}>网络采集的 API 访问记录默认加密保留最近 20 条完整明文报文（5xx 错误另保留最近 20 条，默认保留 7 天）；仅管理员可展开查看并记审计日志。</p>
        {data.view==="visits"&&<button type="button" className={control} aria-pressed={data.linked}
          onClick={()=>load("visits",1,!data.linked)}>只看有报文的访问{data.linked?` · ${data.filtered} 条`:""}</button>}
        {!data.rows.length&&<p>{compareFact?"该接口暂无其他可用的普通样本。":data.view==="samples"?"需要在 Agent 报文上报中开启普通接口采样或等待网络采集产生新访问记录。":data.view==="packets"?"没有有效快照。请检查 Agent 的风险原文补传授权、命中情况和保留期限。":"暂无对应记录。历史命中次数不代表当前留存量。"}</p>}
        <PageViewport page={data.page} total={data.filtered??data.counts[data.view]} pageSize={data.pageSize??pageSize} loading={paging} className="space-y-3">
          {data.rows.map(row=><div key={row.id} className="rounded-xl border border-slate-200 dark:border-slate-800">
          <button className="flex w-full flex-wrap items-center gap-3 p-4 text-left hover:text-cyan-600" aria-expanded={selected===row.id}
            onClick={()=>pick(selected===row.id?"":row.id)}>
            <span className="font-mono">{formatDateTime(row.occurredAt)}</span>
            {"trafficClass" in row && <span className={muted}>{row.trafficClass==="health"||healthEndpoint(endpoint)?"健康检查":"业务访问"}</span>}
            <span>HTTP {row.httpStatus??"—"}</span><span className={muted}>{"backendPath" in row && row.backendPath
              ? "入口 "+endpoint.normalizedPath+" → 后端 :"+row.backendPort+" "+row.backendPath
              : row.endpoint.observedPort?"观测端口 "+row.endpoint.observedPort:"入口未显式指定端口"}</span>
            {(row.passwordCheck==="common"||row.passwordCheck==="short")&&<span className="text-amber-600 dark:text-amber-400">
              {row.passwordCheck==="common"?"弱口令命中":"疑似过短"}</span>}
            <span className="ml-auto text-cyan-700 dark:text-cyan-400">{"state" in row?labels[row.state]:row.link?"有报文 · "+row.link.rule:row.observedBy.includes("network")?"旁路访问摘要":row.observedBy.length?"日志摘要":"访问摘要"} · {selected===row.id?"收起":"展开"}</span>
          </button>
          {selected===row.id&&<div className="border-t border-slate-200 p-4 dark:border-slate-800">{"observedBy" in row&&<div className="mb-3"><RequestPath visit={row.id}/></div>}<PacketDetail row={row} url={url} endpoint={endpoint}/></div>}
        </div>)}
        </PageViewport>
        <Pagination compact label="接口报文分页" page={paging?page:data.page} total={data.filtered??data.counts[data.view]} pageSize={data.pageSize??pageSize} pageSizeOptions={[10,20,50]}
          onPageChange={nextPage=>load(data.view,nextPage,data.linked)}
          onPageSizeChange={nextSize=>load(data.view,1,data.linked,nextSize)}/>
      </>}
    </div>
  </dialog>;
}
