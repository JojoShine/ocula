"use client";

import {SourceBlock} from "./SourceBlock";
import {SuricataMetrics} from "./SuricataMetrics";
import {useEffect,useState} from "react";
import {Check,Logs,Network,ScanLine,ShieldCheck,UsersRound} from "lucide-react";
import {appPath} from "@/lib/app-path";
import {feedNames,isGateway,providers,probeRule,probeReasons,type Provider} from "@/lib/alert-providers";
import {apiFetch,formatDateTime,FACT_STATUS_LABEL,SEVERITY_BADGE_CLASS,SEVERITY_LABEL,type PaginationMeta} from "@/lib/ui-types";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";
import {Select} from "./ui/Select";
import {Input} from "./ui/Input";
import {ConfirmButton} from "./ui/ConfirmDialog";

import {guidance,platformLevel,UTF8_WATCH,utf8Guide} from "@/lib/external-guidance";

const api="/api/v1/external-alerts";
const icons={crowdsec:UsersRound,crs:ShieldCheck,zap:ScanLine,suricata:Network,sigma:Logs};
const instructions:Record<Provider,string>={
  crowdsec:"导入 CrowdSec 原始告警对象或数组。按 scenario 归类，取首个事件的目标信息，不把来源 IP 当作受影响资产。",
  crs:"导入 ModSecurity v3 JSON 审计记录。拆分 transaction.messages 中六位 9 开头的规则编号，忽略其他消息。",
  zap:"导入 ZAP Traditional JSON 报告，按站点、插件和实例拆分。若只接收被动结果，请在上游筛选。",
  suricata:"导入 Suricata EVE JSON 或逐行 JSON。只接收 event_type 为 alert 的事件，其他记录跳过。",
  sigma:"接收 SIEM 导出的 Sigma 命中事件。必填 rule_id、timestamp，可选 event_id、level、host、port、method、path、status。请勿上传规则 YAML。",
};
const states={pending:"待研判",observing:"探测观察",linked:"已关联",dismissed:"已忽略",archived:"已归档"};
type Endpoint={id:string;method:string;normalizedPath:string;observedPort:number;asset:{host:string};business:{name:string}|null};
type Row={relay?:boolean;webSource?:import("@/lib/review").WebSource;probeSignal?:number|null;mutedUntil?:string|null;sourceIp?:string|null;sourceBasis?:"peer"|"proxy"|null;matchContext:string|null;provider:Provider;id:string;ruleKey:string;level:string;host:string|null;port:number|null;method:string|null;path:string|null;
  observedAt:string|null;receivedAt:string;httpStatus:number|null;factId:string|null;fact:{status:string;rule?:{code:string};endpoint:Endpoint}|null};
function sourceLabelFor(row:Pick<Row,"relay"|"sourceBasis">){
  if(row.relay)return "本站网关或本机地址，未还原客户端 · 不按频次升级";
  return row.sourceBasis==="proxy"?"可信代理还原":"连接对端，可能是网关";
}
type Sources={pending:Record<string,number>;cards:Provider[]};
type Page=Sources & {rows:Row[];counts:Record<string,number>;pagination:PaginationMeta;feed:{enabled:boolean;revision:number;lastPushAt:string|null}};
type Choices={rows:Endpoint[];exact:boolean;pagination:PaginationMeta};
const panel="min-w-0 space-y-4 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900";
const muted="break-words text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary="rounded-lg bg-cyan-700 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-800 disabled:opacity-50";
const describe=(e:Endpoint)=>[e.business?.name,e.method,e.asset.host+(e.observedPort?":"+e.observedPort:"")+e.normalizedPath].filter(Boolean).join(" · ");
const message=(e:unknown)=>e instanceof Error?e.message:"操作失败，请重试";

type Decision={until?:string|null;remaining?:number;outcome?:string;token?:string;factId?:string};
function dismissalNotice(result:Decision){
  if(result.remaining)return "已忽略本条，同组还有 "+result.remaining+" 条待核对。";
  switch(result.outcome){
    case "closed":return "已忽略本条，关联事件已自动结案。";
    case "otherSignals":return "本组已处理完，事件仍有其他信号。";
    case "review":return "本组已处理完，事件还涉及其他处置记录，需单独复核。";
    case "alreadyClosed":return "已忽略本条，关联事件此前已结案。";
    default:return "已忽略本条告警。";
  }
}

export function ThirdPartyAlertsTab({onFact}:{onFact:(id:string,options?:{externalAlertId:string})=>void}){
  const [view,change]=useState("pending");
  return <div className="min-w-0 space-y-4">
    <div className="flex flex-wrap items-center gap-2" role="group" aria-label="第三方告警视图">
      {Object.entries({pending:"待核对目标",observing:"探测观察",sources:"来源记录与接入"}).map(([key,label])=>
        <button key={key} className={view===key?primary:action} aria-pressed={view===key} onClick={()=>change(key)}>{label}</button>)}
      <span className={muted}>{view==="sources"?"按来源查看已关联、已忽略和归档记录。":view==="observing"?
        "观察和关注不生成待办。静默期间仍检查异常访问和影响证据。":"低频路径探测已移至「探测观察」。已关联接口的告警在风险研判中处置。"}</span>
    </div>
    {view==="sources"?<ExternalAlertsPanel onFact={onFact}/>:<PendingExternal key={view} observing={view==="observing"}/>}
  </div>;
}

function muteNotice(result:Decision){
  return result.until?"已静默同源同站的频次提醒至 "+formatDateTime(result.until)+"。已有待办保留。":"已解除静默。";
}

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
          description="关联后进入待处置。同一接口和来源规则的证据会合并，仍需人工核实影响。" confirmLabel="确认关联" onConfirm={()=>link(e.id)}>关联到风险</ConfirmButton>
      </div>)}
      </PageViewport>
      <Pagination {...data.pagination} onPageChange={turn} compact/>
    </>}
  </div>;
}

export function ExternalAlertsPanel({onFact}:{onFact?:(id:string,options?:{externalAlertId:string})=>void}){
  const [requested,choose]=useState<Provider|"auto">("auto");
  const [status,filter]=useState("pending");
  const [page,turn]=useState(1);
  const [data,set,paging]=usePageData<Page>(page,requested,status);
  const [sources,setSources]=useState<Sources>();
  const provider=requested==="auto"?sources?.cards[0]:requested;
  const [error,fail]=useState("");
  const [notice,notify]=useState("");
  const [secret,show]=useState("");
  const [busy,lock]=useState(false);
  const [selected,select]=useState("");
  const [version,reload]=useState(0);
  const url=api+"?provider="+provider;
  function switchSource(value:Provider){
    choose(value);show("");notify("");fail("");select("");set(undefined);turn(1);filter("pending");
  }
  useEffect(()=>{
    const controller=new AbortController(),signal=controller.signal;
    apiFetch<Page|Sources>(api+"?provider="+requested+"&status="+status+"&page="+page,{signal}).then(r=>{
      if(!signal.aborted){
        set("feed" in r?r:undefined);
        setSources({cards:r.cards,pending:r.pending});
      }
    })
      .catch(e=>{if(!signal.aborted){set(undefined);fail(message(e));}});
    return ()=>controller.abort();
  },[requested,status,page,version]);
  async function run(fn:()=>Promise<void>){
    lock(true);fail("");notify("");
    try{await fn();if(provider)choose(provider);select("");reload(v=>v+1);}catch(e){fail(message(e));}finally{lock(false);}
  }
  function update(action:string,fields:object){
    return run(async()=>{
      const result=await apiFetch<Decision>(api,{method:"PATCH",body:JSON.stringify({action,...fields})});
      if(action==="mute")notify(muteNotice(result));
      if(action==="dismiss")notify(dismissalNotice(result));
      if(action==="restore")notify("已恢复研判，事件中心将在下一轮同步时重新评估。");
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
        <p className={muted}>网关连续报错进入「事件中心 → 服务可用性」，其他符合条件的告警每分钟纳入风险与事件。唯一匹配时自动关联接口，目标不明确时在「安全分析 → 第三方告警」核对。检测范围与规则数见「引擎管理」。</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {sources?.cards.length?<div role="group" aria-label="告警来源" className="flex flex-wrap gap-2">
          {sources.cards.map(value=>{
            const Icon=icons[value],active=value===provider;
            return <button key={value} type="button" disabled={busy} aria-pressed={active}
              onClick={()=>{if(!active)switchSource(value);}}
              className={"min-w-40 rounded-lg border px-3 py-2 text-left transition-colors focus-visible:ring-2 focus-visible:ring-cyan-500 disabled:opacity-50 "+
                (active?"border-cyan-600 bg-cyan-50 text-cyan-800 dark:border-cyan-400 dark:bg-cyan-500/10 dark:text-cyan-300":"border-slate-200 hover:border-cyan-500 dark:border-slate-700 dark:hover:border-cyan-500")}>
              <span className="flex items-center gap-2 font-medium">
                <Icon size={16} className="shrink-0" aria-hidden/>
                <span className="min-w-0 break-words">{feedNames[value]}</span>
                {active&&<Check size={15} className="ml-auto shrink-0" aria-hidden/>}
              </span>
              <span className="mt-2 flex items-baseline gap-2">
                <span className="text-lg font-semibold tabular-nums">{sources.pending[value]}</span>
                <span className={muted}>待研判</span>
              </span>
            </button>;
          })}
        </div>:<span className={muted}>{sources?"暂无活跃来源的待研判告警":error?"来源加载失败":"正在读取告警来源…"}</span>}
        <span className={muted+" ml-auto"}>历史与接入</span>
        <Select<Provider|""> ariaLabel="历史与接入" placeholder="选择来源" className="w-44 max-w-full"
          value={provider??""} disabled={busy}
          options={providers.map(value=>({value,label:feedNames[value]}))}
          onChange={value=>{if(value&&value!==provider)switchSource(value);}}/>
        <button className={action} disabled={busy} onClick={()=>{fail("");reload(v=>v+1);}}>刷新</button>
      </div>
      {provider==="suricata"&&sources?.cards.includes(provider)&&<SuricataMetrics/>}
      {provider&&<>
        <div className="flex flex-wrap items-center gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          <p className={muted+" min-w-0 flex-1 basis-64"}>{instructions[provider]} 每批最多 2 MB、500 条告警。只保存摘要，原始证据在来源系统查看。</p>
          <label className={primary+" cursor-pointer focus-within:ring-2 focus-within:ring-cyan-500"}>导入 {feedNames[provider]} 告警
            <input type="file" className="sr-only" accept=".json,.jsonl,.ndjson" disabled={busy} onChange={e=>{
              const f=e.target.files?.[0];e.target.value="";if(f)upload(f);
            }}/></label>
        </div>
        {feed&&<details key={provider} className="space-y-3" open={secret?true:undefined}>
          <summary className="cursor-pointer text-xs font-medium">{provider==="suricata"?"通用推送凭据":"自动推送"} · {feed.enabled?"已启用":"未启用"} {feed.lastPushAt&&" · 最近接收 "+formatDateTime(feed.lastPushAt)}</summary>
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
      </>}
      {notice&&<p className="text-xs text-cyan-700 dark:text-cyan-300" role="status">{notice}</p>}
      {error&&<p role="alert" className="text-xs text-rose-600 dark:text-rose-300">{error}</p>}
    </section>
    {provider&&<section className={panel}>
      <div className="flex flex-wrap gap-2">
        {Object.entries(states).filter(([key])=>provider==="crowdsec"||(provider==="sigma"&&key==="archived")||!["archived","observing"].includes(key)).map(([key,name])=><button key={key} className={action+" aria-pressed:bg-cyan-500/10"} disabled={busy} aria-pressed={status===key}
          onClick={()=>{choose(provider);filter(key);turn(1);select("");}}>{name} {data?data.counts[key]??0:"—"}</button>)}
      </div>
      {!data?<p className={muted}>{error?"请刷新重试":"正在读取告警…"}</p>:<>
        {!data.rows.length&&<p className={muted}>{feedNames[provider]} 在此分类下暂无告警。</p>}
        <PageViewport {...data.pagination} loading={paging} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(r=><AlertRow key={r.id} r={r} busy={busy} status={status} selected={selected} select={select} update={update} onFact={onFact}/>)}
        </PageViewport>
        <Pagination {...data.pagination} onPageChange={n=>{choose(provider);turn(n);select("");}}/>
      </>}
    </section>}
  </div>;
}


const sourceLabel=(level:string)=>SEVERITY_LABEL[level]??(level==="info"?"信息":"未上报");

export function AlertExplanation({provider,rule,watch}:{provider:string;rule:string;watch?:boolean}){
  const info=watch?utf8Guide:guidance(provider,rule);
  return <details className={muted+" rounded-lg bg-slate-500/5 px-3 py-2"}>
    <summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">命中原因、误报排查与处置</summary>
    <p className="mt-2"><strong>评级依据</strong>　{watch?utf8Guide.signal:info.priority?"按检测场景初评，实际影响需另行核实。":"沿用来源等级，未提供等级或仅为信息时按低危排队。"}</p>
    {!watch&&<p><strong>检测依据</strong>　{info.signal}</p>}
    <p><strong>如何核实</strong>　{info.check}</p>
    <p><strong>处置建议</strong>　{info.action}</p>
  </details>;
}

function AlertRow({r,busy,status,selected,select,update,onFact}:{r:Row;busy:boolean;status:string;selected:string;
  select:(id:string)=>void;update:(action:string,fields:object)=>void;onFact?:(id:string,options?:{externalAlertId:string})=>void}){
  const watch=r.fact?.status==="observing"&&r.fact.rule?.code===UTF8_WATCH;
  const info=watch?utf8Guide:guidance(r.provider,r.ruleKey);
  const gateway=isGateway(r);
  const probe=r.provider==="crowdsec"&&r.ruleKey===probeRule;
  const [duration,setDuration]=useState("24");
  const score=r.probeSignal??0;
  const hostOnly=r.provider==="crowdsec"&&!r.path;
  return <article className="py-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="min-w-0 flex-1 basis-60 space-y-1">
                <p className="break-all font-medium">{info.title}
                  <span className={muted+" ml-2"}>{feedNames[r.provider]} · {r.ruleKey}</span>
                </p>
                <p className={muted}><strong>平台初评 {SEVERITY_LABEL[watch?"low":score>=3?"high":score?"medium":platformLevel(r.provider,r.ruleKey,r.level)]}</strong>{status==="pending"&&" · 影响待核实"} · 来源等级 {sourceLabel(r.level)} · {r.observedAt?"发生":"接收"}于 {formatDateTime(r.observedAt??r.receivedAt)} {r.httpStatus&&" · HTTP "+r.httpStatus}</p>
                {hostOnly&&<p className="flex flex-wrap items-baseline gap-x-2 text-xs">
                  <span>{r.relay?"连接对端":"来源 IP"}</span>
                  {r.sourceIp?<><strong className="break-all font-mono text-cyan-700 dark:text-cyan-300">{r.sourceIp}</strong>
                    {!r.relay&&r.webSource&&<SourceBlock source={r.webSource} reason={info.title+" · "+r.host}/>}
                    <span className={muted}>{sourceLabelFor(r)}</span></>:
                    <span className={muted}>无法核实 · 缺少可验证的访问记录或来源依据</span>}
                </p>}
                <p className="break-all font-mono text-xs">{hostOnly&&"目标主机 "}{r.fact?describe(r.fact.endpoint):[r.method,r.host,r.port&&"端口 "+r.port,r.path].filter(Boolean).join(" ")||"待核对目标"}</p>
                <p className={muted}>{r.matchContext??(hostOnly?"站点级告警":r.provider==="crs"?"未留存具体命中字段":"仅有来源摘要")} · 记录 {r.id.slice(0,12)} {!gateway&&r.fact&&" · "+FACT_STATUS_LABEL[r.fact.status]}</p>
                {probe&&score>0&&<p className="text-xs font-medium">{probeReasons[score]} · 关联线索需核实</p>}
                {probe&&((r.sourceIp&&!r.relay)||r.mutedUntil)&&<div className="flex flex-wrap items-center gap-2 py-1">
                  {r.mutedUntil?<><span className={muted}>频次静默至 {formatDateTime(r.mutedUntil)}</span>
                    <button className={action} disabled={busy} onClick={()=>update("mute",{id:r.id,hours:0})}>解除静默</button></>:
                    <><Select ariaLabel="静默时长" className="w-28" value={duration} onChange={setDuration} disabled={busy}
                      options={[{value:"1",label:"1 小时"},{value:"24",label:"24 小时"},{value:"168",label:"7 天"}]}/>
                    <button className={action} disabled={busy} onClick={()=>update("mute",{id:r.id,hours:Number(duration)})}>静默同源同站</button></>}
                  <span className={muted}>只限制后续频次提醒，保留已有待办和异常访问告警。</span>
                </div>}
                {watch&&<p className={muted}>{utf8Guide.signal} 不计入待处置漏洞。</p>}
                <AlertExplanation provider={r.provider} rule={r.ruleKey} watch={watch}/>
              </div>
              {status==="observing"?<button className={action} disabled={busy} onClick={()=>update("dismiss",{id:r.id})}>忽略本次</button>:
              status==="archived"?<span className={muted}>{gateway?"去重后未达阈值，已归档":"观察期满，已归档"}</span>:status==="pending"?<>
                {gateway?<span className={muted}>服务可用性事件</span>:<button className={primary} disabled={busy} onClick={()=>select(selected===r.id?"":r.id)}>{selected===r.id?"收起":"核对接口"}</button>}
                <button className={action} disabled={busy} onClick={()=>void update("dismiss",{id:r.id})}>忽略</button>
              </>:status==="dismissed"?<button className={action} disabled={busy} onClick={()=>void update("restore",{id:r.id})}>恢复研判</button>:
              gateway?<span className={muted}>历史可用性记录</span>:r.factId&&onFact?<button className={action} onClick={()=>onFact(r.factId!,{externalAlertId:r.id})}>查看本次证据</button>:"风险已移除"}
            </div>
            {selected===r.id&&<Candidates id={r.id} busy={busy} link={endpointId=>void update("link",{id:r.id,endpointId})}/>}
          </article>;
}

type Group=Pick<Row,"relay"|"sourceIp"|"sourceBasis"|"mutedUntil"|"probeSignal"|"provider"|"method"|"host"|"port"|"path"|"ruleKey">&{key:string;reason:string;severity:string;sourceLevel:string;hits:number;last:string};
export function PendingExternal({group="",refresh,observing=false}:{group?:string;refresh?:()=>void;observing?:boolean}){
  const [search,setSearch]=useState("");
  const [severity,setSeverity]=useState("");
  const [source,setSource]=useState("");
  const [page,turn]=useState(1);
  const [version,reload]=useState(0);
  const [chosen,choose]=useState(group);
  const [groupPage,rememberPage]=useState(1);
  const [selected,select]=useState("");
  const [busy,lock]=useState(false);
  const [error,fail]=useState("");
  const [notice,notify]=useState("");
  const [data,set,paging]=usePageData<{rows:(Group|Row)[];pagination:PaginationMeta}>(page,chosen,search,severity,source,observing);
  const params=new URLSearchParams({queue:chosen,view:observing?"observing":"pending",severity:chosen?"":severity,source,q:chosen?"":search,page:String(page),pageSize:group?"5":"10"}).toString();
  useEffect(()=>{
    const c=new AbortController();
    const timer=setTimeout(()=>{
      apiFetch<NonNullable<typeof data>>(api+"?"+params,{signal:c.signal}).then(result=>{
        if(!c.signal.aborted){set(result);fail("");}
      }).catch(e=>{if(!c.signal.aborted)fail(message(e));});
    },search?180:0);
    const refreshTimer=setTimeout(()=>reload(v=>v+1),60000);
    return ()=>{clearTimeout(timer);clearTimeout(refreshTimer);c.abort();};
  },[params,version,set,search]);
  async function update(action:string,fields:object){
    lock(true);fail("");notify("");
    try{
      const result=await apiFetch<Decision>(api,{method:"PATCH",body:JSON.stringify({action,...fields})});
      if(!group&&action==="dismiss"&&(observing?data?.pagination.total===1:result.remaining===0))open("");
      notify(action==="mute"?muteNotice(result):observing?"已忽略本次探测，后续记录仍会评估。":action==="link"?"已关联，请在待处置风险中查看。":dismissalNotice(result));
      select("");reload(v=>v+1);refresh?.();
    }catch(e){fail(message(e));}finally{lock(false);}
  }
  const open=(key:string)=>{
    if(key)rememberPage(page);
    choose(key);turn(key?1:groupPage);select("");notify("");
  };
  return <section className={panel}>
    <div className="flex flex-wrap items-center gap-2">
      {chosen&&!group&&<button className={action} disabled={busy} onClick={()=>open("")}>返回告警分组</button>}
      <h3 className="font-semibold">{observing?(chosen?"探测记录":"探测来源"):chosen?"待核对告警明细":"待核对目标"} {data&&data.pagination.total+(chosen?" 条":" 组")}</h3>
      {!chosen&&<>
        <Input aria-label="搜索第三方告警" value={search} maxLength={120} placeholder="搜索规则、编号、主机或路径"
          containerClassName="min-w-0 flex-1 basis-64" onChange={e=>{setSearch(e.target.value);turn(1);}}/>
        {!observing&&<><Select ariaLabel="筛选告警来源" className="w-40" value={source} onChange={v=>{setSource(v);turn(1);}}
          options={[{value:"",label:"全部来源"},...providers.map(value=>({value,label:feedNames[value]}))]}/>
        <Select ariaLabel="筛选平台初评" className="w-36" value={severity} onChange={v=>{setSeverity(v);turn(1);}}
          options={[{value:"",label:"全部初评"},...Object.entries(SEVERITY_LABEL).map(([value,label])=>({value,label}))]}/></>}
      </>}
      <button className={action+" ml-auto"} disabled={busy} onClick={()=>reload(v=>v+1)}>刷新告警</button>
    </div>
    <p className={muted}>{observing?"同源同站按告警条数统计。已登记的网关对端不按频次升级。其他来源 24 小时内第 2 条进入关注，1 小时内达 3 条或 24 小时内达 5 条升级预警。观察记录满 24 小时未升级即归档。来源不明时逐条展示。":chosen?"忽略仅作用于单条记录。若事件只包含已忽略的第三方告警，将自动结案。":"平台初评用于排序，来源等级保留原值。命中不代表漏洞已确认。"}</p>
    {error&&<p className="text-rose-500" role="alert">{error}</p>}
    {notice&&<p className="text-cyan-700 dark:text-cyan-300" role="status">{notice}</p>}
    {(!data||paging)&&!error&&<p className={muted}>正在读取告警…</p>}
    {data&&!data.pagination.total&&<p className={muted}>{observing?"暂无观察中的探测。已归档记录可在「来源记录与接入」查看。":"暂无待核对告警。"}</p>}
    {data?.rows.map(r=>"key" in r?
      <button key={r.key} className="flex w-full flex-wrap items-center gap-3 border-t border-slate-500/20 pt-3 text-left" onClick={()=>open(r.key)}>
        <span className={"rounded-md px-2 py-1 text-xs font-medium "+SEVERITY_BADGE_CLASS[r.severity]}>{observing?(r.hits>1&&!r.relay?"关注":"观察"):r.probeSignal?(r.probeSignal>=3?"高风险":"预警"):"初评 "+SEVERITY_LABEL[r.severity]}</span>
        <span className="min-w-0 flex-1 basis-64 break-all"><strong>{guidance(r.provider,r.ruleKey).title}</strong>
          <span className={muted+" block"}>{feedNames[r.provider]} · {r.ruleKey} · 来源等级 {sourceLabel(r.sourceLevel)} · 影响待核实</span>
          {r.ruleKey===probeRule&&<span className="block break-all text-xs text-cyan-700 dark:text-cyan-300">
            {r.relay?"连接对端":"来源 IP"} {r.sourceIp??"无法核实"}{r.sourceIp&&" · "+sourceLabelFor(r)}
            {r.mutedUntil&&" · 频次静默至 "+formatDateTime(r.mutedUntil)}</span>}
          <span className={muted+" block"}>{r.host&&!r.path&&"目标主机 "}{[r.method,r.host,r.port,r.path].filter(Boolean).join(" ")} · {r.reason}</span>
        </span>
        <span className={muted}>最近接收 {formatDateTime(r.last)}</span>
        <span className="text-cyan-700 dark:text-cyan-300">{observing?"查看":"核对"} {r.hits} 条 →</span>
      </button>:<AlertRow key={r.id} r={r} busy={busy} selected={selected} select={select} status={observing?"observing":"pending"} update={update}/>)}
    {data&&data.pagination.totalPages>1&&<Pagination compact={!!group} {...data.pagination} onPageChange={n=>{select("");turn(n);}}/>}
  </section>;
}
