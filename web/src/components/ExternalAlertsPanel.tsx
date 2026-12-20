"use client";

import {useEffect,useState} from "react";
import {Check,Logs,Network,ScanLine,ShieldCheck,UsersRound} from "lucide-react";
import {appPath} from "@/lib/app-path";
import {feedNames,providers,type Provider} from "@/lib/alert-providers";
import {apiFetch,formatDateTime,FACT_STATUS_LABEL,SEVERITY_LABEL,type PaginationMeta} from "@/lib/ui-types";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";
import {Input} from "./ui/Input";
import {ConfirmButton} from "./ui/ConfirmDialog";

const api="/api/v1/external-alerts";
const icons={crowdsec:UsersRound,crs:ShieldCheck,zap:ScanLine,suricata:Network,sigma:Logs};
const instructions:Record<Provider,string>={
  crowdsec:"导入 CrowdSec 原始告警对象或数组。按 scenario 归类，取首个事件的目标信息，不把来源 IP 当作受影响资产。",
  crs:"导入 ModSecurity v3 JSON 审计记录。拆分 transaction.messages 中六位 9 开头的规则编号，忽略其他消息。",
  zap:"导入 ZAP Traditional JSON 报告，按站点、插件和实例拆分。若只接收被动结果，请在上游筛选。",
  suricata:"导入 Suricata EVE JSON 或逐行 JSON。只接收 event_type 为 alert 的事件，其他记录跳过。",
  sigma:"接收 SIEM 导出的 Sigma 命中事件。必填 rule_id、timestamp，可选 event_id、level、host、port、method、path、status。请勿上传规则 YAML。",
};
const states={pending:"待研判",linked:"已关联",dismissed:"已忽略"};
type Endpoint={id:string;method:string;normalizedPath:string;observedPort:number;asset:{host:string};business:{name:string}|null};
type Row={id:string;ruleKey:string;level:string;host:string|null;port:number|null;method:string|null;path:string|null;
  observedAt:string|null;receivedAt:string;httpStatus:number|null;factId:string|null;fact:{status:string;endpoint:Endpoint}|null};
type Page={pending:Record<string,number>;rows:Row[];counts:Record<string,number>;pagination:PaginationMeta;feed:{enabled:boolean;revision:number;lastPushAt:string|null}};
type Choices={rows:Endpoint[];exact:boolean;pagination:PaginationMeta};
const panel="min-w-0 space-y-4 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900";
const muted="break-words text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary="rounded-lg bg-cyan-700 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-800 disabled:opacity-50";
const describe=(e:Endpoint)=>[e.business?.name,e.method,e.asset.host+(e.observedPort?":"+e.observedPort:"")+e.normalizedPath].filter(Boolean).join(" · ");
const message=(e:unknown)=>e instanceof Error?e.message:"操作失败，请重试";

function Candidates({id,busy,link}:{id:string;busy:boolean;link:(endpointId:string)=>void}){
  const [q,search]=useState("");
  const [page,turn]=useState(1);
  const [data,set,paging]=usePageData<Choices>(page,id,q);
  const [error,fail]=useState("");
  useEffect(()=>{
    const controller=new AbortController(),signal=controller.signal;
    fail("");
    const timer=setTimeout(()=>{
      const params=new URLSearchParams({candidates:id,q,page:String(page)});
      apiFetch<Choices>(api+"?"+params,{signal}).then(r=>{if(!signal.aborted)set(r);})
        .catch(e=>{if(!signal.aborted){set(undefined);fail(message(e));}});
    },q?220:0);
    return ()=>{controller.abort();clearTimeout(timer);};
  },[id,q,page]);
  return <div className="mt-3 space-y-3 rounded-lg bg-slate-50 p-3 dark:bg-slate-950">
    <Input aria-label="查找关联接口" value={q} onChange={e=>{search(e.target.value);turn(1);}} maxLength={120} placeholder="按业务、主机或接口路径查找"/>
    {error?<p role="alert">{error}</p>:!data?<p className={muted}>正在查找…</p>:<>
      <p className={muted}>{!data.rows.length?"无匹配结果。可搜索已有接口，非 API 告警可保留在待研判列表。":data.exact?"已按主机、方法和路径筛选，请核对端口与业务。":"请核对目标，避免把来源主机关联到业务接口。"}</p>
      <PageViewport compact {...data.pagination} loading={paging} className="space-y-3">
        {data.rows.map(e=><div key={e.id} className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all font-mono text-xs">{describe(e)}</span>
        <ConfirmButton compact disabled={busy} title="关联已有接口" target={describe(e)}
          description="新风险先进入观察，同一接口和来源规则的后续证据会合并。关联不会确认风险。" confirmLabel="确认关联" onConfirm={()=>link(e.id)}>关联到风险</ConfirmButton>
      </div>)}
      </PageViewport>
      <Pagination {...data.pagination} onPageChange={turn} compact/>
    </>}
  </div>;
}

export function ExternalAlertsPanel({onFact}:{onFact?:(id:string)=>void}){
  const [provider,choose]=useState<Provider>("crowdsec");
  const [status,filter]=useState("pending");
  const [page,turn]=useState(1);
  const [data,set,paging]=usePageData<Page>(page,provider,status);
  const [pending,setPending]=useState<Page["pending"]>();
  const [error,fail]=useState("");
  const [notice,notify]=useState("");
  const [secret,show]=useState("");
  const [busy,lock]=useState(false);
  const [selected,select]=useState("");
  const [version,reload]=useState(0);
  const url=api+"?provider="+provider;
  useEffect(()=>{
    const controller=new AbortController(),signal=controller.signal;
    apiFetch<Page>(url+"&status="+status+"&page="+page,{signal}).then(r=>{
      if(!signal.aborted){set(r);setPending(r.pending);}
    })
      .catch(e=>{if(!signal.aborted){set(undefined);fail(message(e));}});
    return ()=>controller.abort();
  },[url,status,page,version]);
  async function run(fn:()=>Promise<void>){
    lock(true);fail("");notify("");
    try{await fn();select("");reload(v=>v+1);}catch(e){fail(message(e));}finally{lock(false);}
  }
  function update(action:string,fields:object){
    return run(async()=>{
      const result=await apiFetch<{token?:string;factId?:string}>(api,{method:"PATCH",body:JSON.stringify({action,...fields})});
      if(action==="rotate"||action==="revoke")show(result.token??"");
      if(result.factId){notify("已加入风险处置，可从「已关联」查看证据。");filter("linked");turn(1);}
    });
  }
  function upload(file:File){
    void run(async()=>{
      if(!file.size||file.size>2097152)throw new Error("请选择 2 MB 以内的非空文件");
      const result=await apiFetch<{added:number;duplicates:number;skipped:number}>(url,{method:"POST",body:await file.text()});
      notify("新增 "+result.added+" 条 · 重复 "+result.duplicates+" 条 · 跳过非目标记录 "+result.skipped+" 条");
      filter("pending");turn(1);
    });
  }
  const feed=data?.feed;
  return <div className="min-w-0 space-y-4">
    <section className={panel}>
      <div>
        <h3 className="font-semibold">第三方告警</h3>
        <p className={muted}>选择来源，查看上游引擎已检出的告警。</p>
      </div>
      <div role="group" aria-label="告警来源" className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
        {providers.map(value=>{
          const Icon=icons[value],active=value===provider;
          return <button key={value} type="button" disabled={busy} aria-pressed={active}
            onClick={()=>{
              if(active)return;
              choose(value);show("");notify("");fail("");select("");set(undefined);turn(1);filter("pending");
            }}
            className={"min-w-0 rounded-lg border p-3 text-left transition-colors focus-visible:ring-2 focus-visible:ring-cyan-500 disabled:opacity-50 "+
              (active?"border-cyan-600 bg-cyan-50 text-cyan-800 dark:border-cyan-400 dark:bg-cyan-500/10 dark:text-cyan-300":"border-slate-200 hover:border-cyan-500 dark:border-slate-700 dark:hover:border-cyan-500")}>
            <span className="flex items-center gap-2 font-medium">
              <Icon size={16} className="shrink-0" aria-hidden/>
              <span className="min-w-0 break-words">{feedNames[value]}</span>
              {active&&<Check size={15} className="ml-auto shrink-0" aria-hidden/>}
            </span>
            <span className="mt-2 flex items-baseline gap-2">
              <span className="text-lg font-semibold tabular-nums">{pending?pending[value]??0:"—"}</span>
              <span className={muted}>待研判</span>
            </span>
          </button>;
        })}
      </div>
      <div className="flex flex-wrap items-center gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
        <p className={muted+" min-w-0 flex-1 basis-64"}>{instructions[provider]} 每批最多 2 MB、500 条告警。只保存摘要，原始证据在来源系统查看。</p>
        <label className={primary+" cursor-pointer focus-within:ring-2 focus-within:ring-cyan-500"}>导入 {feedNames[provider]} 告警
          <input type="file" className="sr-only" accept=".json,.jsonl,.ndjson" disabled={busy} onChange={e=>{
            const f=e.target.files?.[0];e.target.value="";if(f)upload(f);
          }}/></label>
      </div>
      {feed&&<details key={provider} className="space-y-3" open={secret?true:undefined}>
        <summary className="cursor-pointer text-xs font-medium">自动推送 · {feed.enabled?"已启用":"未启用"} {feed.lastPushAt&&" · 最近接收 "+formatDateTime(feed.lastPushAt)}</summary>
        <div className={muted+" space-y-2"}>
          <p className="break-all">POST {window.location.origin+appPath(url)}</p>
          <p>使用 HTTPS，设置 Content-Type 为 application/json 或 application/x-ndjson，Authorization 使用 Bearer 加空格和本来源凭据。凭据仅允许写入。</p>
          {secret&&<div className="space-y-2"><p>凭据只显示一次，请安全保存。</p>
            <input className="w-full rounded border border-current bg-transparent p-2 font-mono" readOnly aria-label="推送凭据" value={secret} onFocus={e=>e.target.select()}/>
            <button className={action} onClick={()=>show("")}>已保存，隐藏凭据</button></div>}
          <div className="flex flex-wrap gap-2">{feed.enabled?<>
            {(["rotate","revoke"] as const).map(a=><ConfirmButton key={a} compact disabled={busy} title={a==="rotate"?"轮换凭据":"撤销凭据"} target={feedNames[provider]}
              description="现有凭据立即失效，历史记录保留。" confirmLabel="确认" onConfirm={()=>update(a,{provider,revision:feed.revision})}>
              {a==="rotate"?"轮换凭据":"撤销凭据"}</ConfirmButton>)}
          </>:<button className={action} disabled={busy} onClick={()=>void update("rotate",{provider,revision:feed.revision})}>生成推送凭据</button>}</div>
        </div>
      </details>}
      {notice&&<p className="text-xs text-cyan-700 dark:text-cyan-300" role="status">{notice}</p>}
      {error&&<p role="alert" className="text-xs text-rose-600 dark:text-rose-300">{error}</p>}
    </section>
    <section className={panel}>
      <div className="flex flex-wrap gap-2">
        {Object.entries(states).map(([key,name])=><button key={key} className={action+" aria-pressed:bg-cyan-500/10"} disabled={busy} aria-pressed={status===key}
          onClick={()=>{filter(key);turn(1);select("");}}>{name} {data?data.counts[key]??0:"—"}</button>)}
        <button className={action+" ml-auto"} disabled={busy} onClick={()=>{fail("");reload(v=>v+1);}}>刷新</button>
      </div>
      {!data?<p className={muted}>{error?"请刷新重试":"正在读取告警…"}</p>:<>
        {!data.rows.length&&<p className={muted}>{feedNames[provider]} 在此分类下暂无告警。</p>}
        <PageViewport {...data.pagination} loading={paging} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(r=><article key={r.id} className="py-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="min-w-0 flex-1 basis-60 space-y-1">
                <p className="break-all font-medium">{feedNames[provider]} · {r.ruleKey}</p>
                <p className={muted}>来源等级 {SEVERITY_LABEL[r.level]??(r.level==="info"?"信息":"未知")} · {r.observedAt?"发生":"接收"}于 {formatDateTime(r.observedAt??r.receivedAt)} {r.httpStatus&&" · HTTP "+r.httpStatus}</p>
                <p className="break-all font-mono text-xs">{r.fact?describe(r.fact.endpoint):[r.method,r.host,r.port&&"端口 "+r.port,r.path].filter(Boolean).join(" ")||"待核对目标"}</p>
                <p className={muted}>记录 {r.id.slice(0,12)} {r.fact&&" · "+FACT_STATUS_LABEL[r.fact.status]}</p>
              </div>
              {status==="pending"?<>
                <button className={primary} disabled={busy} onClick={()=>select(selected===r.id?"":r.id)}>{selected===r.id?"收起":"核对接口"}</button>
                <button className={action} disabled={busy} onClick={()=>void update("dismiss",{id:r.id})}>忽略</button>
              </>:status==="dismissed"?<button className={action} disabled={busy} onClick={()=>void update("restore",{id:r.id})}>恢复研判</button>:
              r.factId&&onFact?<button className={action} onClick={()=>onFact(r.factId!)}>查看风险与证据</button>:"风险已移除"}
            </div>
            {selected===r.id&&<Candidates id={r.id} busy={busy} link={endpointId=>void update("link",{id:r.id,endpointId})}/>}
          </article>)}
        </PageViewport>
        <Pagination {...data.pagination} onPageChange={n=>{turn(n);select("");}}/>
      </>}
    </section>
  </div>;
}
