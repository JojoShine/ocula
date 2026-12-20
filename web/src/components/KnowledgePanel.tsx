"use client";

import {useEffect,useState} from "react";
import type {KnowledgeBinding, KnowledgeEntry, KnowledgeRow} from "@/lib/knowledge";
import {apiFetch,FACT_STATUS_LABEL,SEVERITY_LABEL,SEVERITY_BADGE_CLASS,formatDateTime,type PaginationMeta} from "@/lib/ui-types";
import {entryTopic,ruleTopic,topics,topicKeys,type Topic} from "@/lib/passive-topics";
import {Input} from "./ui/Input";
import {Select} from "./ui/Select";
import { Pagination, PageViewport } from "./ui/Pagination";
import {ConfirmButton} from "./ui/ConfirmDialog";

const endpoint="/api/v1/knowledge";
const panel="min-w-0 space-y-3 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary="rounded-lg bg-cyan-700 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-800 disabled:opacity-50";
const topicOptions=[{value:"",label:"全部主题"},...topicKeys.map(value=>({value,label:topics[value]}))];
const levels=[{value:"",label:"全部等级"},...Object.entries({...SEVERITY_LABEL,info:"信息"}).map(([value,label])=>({value,label}))];
type Counts={added:number;updated:number;removed:number;total:number};
type Edition=Counts & {id:number;source:string;version:string;createdAt:string;restoredFrom:number|null};
type Preview=Counts & {parent:number;source:string;version:string;duplicates:number;unchanged:boolean};
type Page={history:Edition[];sources:string[];rows:KnowledgeRow[];related:number;pagination:PaginationMeta};
const post=<T,>(data:unknown)=>apiFetch<T>(endpoint,{method:"POST",body:JSON.stringify(data)});
const errorText=(e:unknown)=>e instanceof Error?e.message:"操作失败，请重试";
const change=(v:Counts)=>`新增 ${v.added} · 更新 ${v.updated} · 移除 ${v.removed} · 共 ${v.total} 条`;

function EntryInfo({item}:{item:KnowledgeEntry}) {
  return <div className="space-y-1 break-words text-xs leading-6">
    <p>适用范围　{item.affected||"来源未提供，请核对实际组件及版本"}</p>
    <p>修复建议　{item.remediation||"来源未提供，请向维护方核对修复公告"}</p>
    {item.product && <p>关联服务　{item.product}</p>}
    {item.passive&&<p>被动条件　{item.passive.ruleCode} · 24 小时内至少 {item.passive.minEvidence} 次证据 {item.passive.versions?.join(" / ")}</p>}
  </div>;
}

function ImportPanel({data,refresh}:{data:Page;refresh:(source:string)=>void}) {
  const [pending,setPending]=useState<{pack:unknown;preview:Preview}>();
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState("");
  const [error,setError]=useState("");
  const current=data.history[0];
  async function run(fn:()=>Promise<void>) {
    setBusy(true);setMessage("");setError("");
    try {await fn();} catch(e){setError(errorText(e));} finally {setBusy(false);}
  }
  function preview(file:File) {
    setPending(undefined);
    void run(async()=>{
      if(!file.size||file.size>2*1024*1024-256) throw new Error("请选择 2 MB 以内的 JSON 文件");
      let pack:unknown;
      try {pack=JSON.parse(await file.text());} catch {throw new Error("无法读取目录，请选择有效的 JSON 文件");}
      const result=await post<Preview>({action:"preview",pack});
      if(result.unchanged) setMessage("目录内容一致，无需重复导入。");
      else setPending({pack,preview:result});
    });
  }
  function commit(body:unknown) {
    void run(async()=>{
      const result=await post<Preview>(body);
      setMessage(result.unchanged?"目录内容一致":result.source+" · "+result.version+"　"+change(result));
      setPending(undefined);refresh(result.source);
    });
  }
  return <section className={panel}>
    <div className="flex flex-wrap items-center gap-3">
      <div className="mr-auto"><h3 className="font-semibold">漏洞知识库{current && <span className="ml-2 text-cyan-700 dark:text-cyan-300">{current.total} 条</span>}</h3>
        <p className={muted}>仅关联已有资产和流量风险，不执行模板。来源等级仅供研判参考。</p>
      </div>
      <label className={action+" cursor-pointer focus-within:ring-2 focus-within:ring-cyan-500"}>导入 JSON
        <input type="file" className="sr-only" disabled={busy} accept=".json,application/json" onChange={e=>{const f=e.target.files?.[0];e.target.value="";if(f)preview(f);}}/>
      </label>
    </div>
    {busy && <p role="status">正在处理目录…</p>}
    {message && <p role="status" className="text-emerald-700 dark:text-emerald-300">{message}</p>}
    {error && <p role="alert" className="text-rose-600 dark:text-rose-300">{error}</p>}
    {pending && <div className="space-y-2 rounded-lg bg-cyan-500/10 p-3">
      <p className="break-all font-medium">{pending.preview.source} · {pending.preview.version}</p>
      <p>{change(pending.preview)} · 跳过重复 {pending.preview.duplicates}</p>
      <div className="flex gap-2"><button className={primary} disabled={busy} onClick={()=>commit({action:"import",parent:pending.preview.parent,pack:pending.pack})}>确认导入</button>
        <button className={action} disabled={busy} onClick={()=>setPending(undefined)}>取消</button></div>
    </div>}
    <div className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
      {current && <details><summary className="cursor-pointer break-all text-xs font-medium">版本记录　{current.source} · {current.version}　{formatDateTime(current.createdAt)}</summary>
        {data.history.map(v=><div key={v.id} className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>#{v.id} · {v.version} {v.restoredFrom&&" · 恢复自 #"+v.restoredFrom} · {formatDateTime(v.createdAt)}<p className={muted}>{change(v)}</p></div>
          {v.id===current.id?"当前版本":<ConfirmButton compact disabled={busy||!!pending} title="恢复历史目录" target={v.source+" · "+v.version}
            description="恢复该来源的完整快照，保留版本记录和已关联的风险依据。" confirmLabel="确认回滚"
            onConfirm={()=>commit({action:"restore",parent:current.id,id:v.id})}>回滚</ConfirmButton>}
        </div>)}
      </details>}
      <details className={muted}><summary className="cursor-pointer">支持的格式与增量更新方式</summary>
        <p className="mt-2">接受 afrog.metadata.catalog.v1 和 ocula.knowledge.v1。相同来源按 id 更新，未列出的条目保持不变。更新请换用新版本号，删除需在 remove 中列出编号。最多 5000 条，文件小于 2 MB。</p>
        <p>可选 passive 仅复核已有流量证据。ruleCode 填支持的内置规则编号，minEvidence 为 1 至 20。限定版本时需提供 product，在资产服务名中登记 产品@版本。仅精确匹配，不执行表达式。</p>
        <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-50 p-3 dark:bg-slate-950">{JSON.stringify({format:"ocula.knowledge.v1",source:"example",sourceVersion:"1",entries:[{id:"EXAMPLE-01",name:"示例组件更新",severity:"info",cve:[],product:"示例服务",passive:{ruleCode:"STACK_TRACE_LEAK",minEvidence:2,versions:["1.0.0"]},affected:"旧版本",remediation:"升级后复核"}],remove:[]},null,2)}</pre>
      </details>
    </div>
  </section>;
}

type Props={initialTopic?:string;initialSource?:string;onPassive?:()=>void;onFact?:(id:string)=>void;pick?:(editionId:number,item:KnowledgeEntry)=>void;disabled?:boolean};
export function KnowledgePanel({onFact,pick,disabled,initialTopic,initialSource,onPassive}:Props) {
  const [source,setSource]=useState(initialSource??"");
  const [topic,setTopic]=useState(initialTopic??"");
  const [q,search]=useState("");
  const [level,filter]=useState("");
  const [linked,onlyLinked]=useState(false);
  const [page,turn]=useState(1);
  const [version,reload]=useState(0);
  const [data,setData]=useState<Page>();
  const [error,setError]=useState("");
  const [loading,setLoading]=useState(true);
  const params=new URLSearchParams({source,topic,q:q.trim(),severity:level,related:linked?"1":"0",page:String(page),pageSize:pick?"5":"20"}).toString();
  useEffect(()=>{
    const controller=new AbortController();
    const {signal}=controller;
    setLoading(true);setError("");
    const timer=setTimeout(()=>{
      apiFetch<Page>(endpoint+"?"+params,{signal}).then(r=>{
        if(!signal.aborted) {setData(r);setLoading(false);}
      }).catch(e=>{if(!signal.aborted){setError(errorText(e));setLoading(false);}});
    },q?220:0);
    return ()=>{clearTimeout(timer);controller.abort();};
  },[params,version,q]);
  const edition=data?.history[0];
  function refresh(name:string) {setSource(name);turn(1);search("");filter("");onlyLinked(false);reload(v=>v+1);}
  return <div className="min-w-0 space-y-3">
    {onPassive&&<button type="button" className={action} onClick={onPassive}>返回被动检测</button>}
    {!pick&&data&&<ImportPanel data={data} refresh={refresh}/>}
    <div className={panel}>
      <div className="flex flex-wrap items-center gap-2">
        {!!data?.sources.length && <Select ariaLabel="知识来源" value={edition?.source??""} options={data.sources.map(value=>({value,label:value}))} onChange={refresh}/>}
        <Input className="min-w-0 flex-1 basis-44" placeholder="搜索名称、编号或 CVE" aria-label="搜索漏洞知识" maxLength={180} value={q} onChange={e=>{search(e.target.value);turn(1);}}/>
        <Select ariaLabel="知识主题" options={topicOptions} value={topic} onChange={value=>{setTopic(value);turn(1);}}/>
        <Select ariaLabel="来源等级" options={levels} value={level} onChange={value=>{filter(value);turn(1);}}/>
        {!pick&&<button className={action+" aria-pressed:bg-cyan-500/10"} aria-pressed={linked} onClick={()=>{onlyLinked(!linked);turn(1);}}>仅看关联 {data?.related??0}</button>}
      </div>
      <div className={muted+" flex flex-wrap items-center gap-2"}>
        {topic?"同类参考只按主题筛选，需核对产品、版本和证据。":"直接关联为零时，仍可按主题查阅同类参考。"}
        {topic&&<button className="underline" onClick={()=>{setTopic("");turn(1);}}>查看全部主题</button>}
      </div>
      {error?<p role="alert">{error} <button className={action} onClick={()=>reload(v=>v+1)}>重试</button></p>:loading&&!data?<p role="status" className={muted}>正在读取知识库…</p>:
      !edition?<p className={muted}>{pick?"暂无知识条目，请先在「检测规则 → 被动检测 → 知识目录」导入目录。":"暂无知识条目，可在上方导入 JSON 目录。"}</p>:!data?.rows.length?
        <p className={muted}>{linked?"暂无关联。仅按已有风险的 CVE、资产 CVE 标签、明确的服务名、被动条件或人工选择关联。":"没有符合条件的条目"}</p>:
        <PageViewport {...data.pagination} compact={!!pick} loading={loading} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(item=><details key={edition.id+":"+item.id} className="py-3">
            <summary className="cursor-pointer list-none">
              <span className="flex items-start gap-3">
                <span className={"shrink-0 rounded px-2 py-1 text-xs "+(SEVERITY_BADGE_CLASS[item.severity]??"bg-slate-500/10")}>{SEVERITY_LABEL[item.severity]??"信息"}</span>
                <span className="min-w-0 flex-1 break-words font-medium">{item.name}
                  <span className={muted+" mt-1 block break-all"}>{[item.id,...item.cve.filter(v=>v!==item.id),...(entryTopic(item)?[topics[entryTopic(item)!]]:[])].join(" · ")}</span>
                </span>
                <span className="shrink-0 text-xs text-cyan-700 dark:text-cyan-300">{item.hints.length?"关联 "+item.hints.length:"详情"}</span>
              </span>
            </summary>
            <div className="mt-3 space-y-2 rounded-lg bg-slate-50 p-3 dark:bg-slate-950/60">
              <EntryInfo item={item}/>
              {item.hints.map((h,i)=><div key={i} className="flex flex-wrap items-center gap-2 text-xs">
                <span className="break-all">{h.host} · {h.reason}{h.requests!==undefined&&" · 资产近 24 小时 "+h.requests+" 次请求"}{h.version?" · "+h.version:" · 待核实"}</span>
                {h.status && <span>{FACT_STATUS_LABEL[h.status]} {h.assignee}</span>}
                {h.factId&&onFact&&<button className={action} onClick={()=>onFact(h.factId!)}>查看风险与复核</button>}
              </div>)}
              {pick&&<button className={primary} disabled={disabled} onClick={()=>pick(edition.id,item)}>关联到当前风险</button>}
            </div>
          </details>)}
        </PageViewport>}
      {data&&!error&&<Pagination page={data.pagination.page} pageSize={data.pagination.pageSize} total={data.pagination.total} onPageChange={turn} compact={!!pick}/>}
    </div>
  </div>;
}

export function FactKnowledge({id,cycle,binding,fixed,onChange,ruleCode}:{ruleCode:string;id:string;cycle:number;binding:KnowledgeBinding|null;fixed:boolean;onChange:(value:KnowledgeBinding|null)=>void}) {
  const [open,toggle]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  async function update(action:"link"|"unlink",editionId:number,entryId:string) {
    setBusy(true);setError("");
    try {
      const result=await post<{binding:KnowledgeBinding|null}>({action,factId:id,cycle,editionId,entryId});
      onChange(result.binding);toggle(false);
    } catch(e){setError(errorText(e));} finally {setBusy(false);}
  }
  if(!binding&&fixed)return null;
  return <div className="space-y-2">
    {binding?<div className={panel}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all font-medium">关联知识 · {binding.entry.name}</span>
        {!fixed&&<button className={action} disabled={busy} onClick={()=>void update("unlink",binding.editionId,binding.entry.id)}>解除关联</button>}
      </div>
      <p className={muted+" break-all"}>{binding.source} · {binding.version} · {binding.entry.id} {binding.entry.cve.join(" ")}</p>
      <EntryInfo item={binding.entry}/>
    </div>:<button className={action} onClick={()=>toggle(!open)}>{open?"收起知识库":"关联漏洞知识"}</button>}
    {error&&<p role="alert" className="text-xs text-rose-600 dark:text-rose-300">{error}</p>}
    {open&&!binding&&<>
      <p className={muted}>核对适用范围后选择一条知识。关联不会确认风险，所选版本将写入确认后的 PDF。</p>
      <KnowledgePanel initialTopic={ruleTopic(ruleCode)} disabled={busy} pick={(edition,item)=>void update("link",edition,item.id)}/>
    </>}
  </div>;
}

const stages={watch:"待观察",suspected:"疑似",confirmed:"已确认"};
type Stage=keyof typeof stages;
type Analysis={
  pagination:PaginationMeta;sources:string[];source?:string;version?:string;catalog:number;classified:number;checks:number;
  counts:Record<Stage,number>;attacks:{attempt:number;blocked:number;impact:number};
  inventory:{scope:string;product:string;version:string|null;source:string}[];
  rows:{id:string;host:string;method:string;path:string;name:string;stage:Stage;topic?:Topic;count:number;last:string;
    references:number;matches:number;suggestions:Pick<KnowledgeEntry,"id"|"name"|"remediation">[]}[];
};
export function PassivePanel({onFact,onAttacks,onReference}:Pick<Props,"onFact">&{onAttacks?:()=>void;onReference:(source:string,topic:string)=>void}){
  const [topic,setTopic]=useState("");
  const [source,setSource]=useState("");
  const [stage,setStage]=useState("");
  const [page,turn]=useState(1);
  const [version,reload]=useState(0);
  const [data,setData]=useState<Analysis>();
  const [error,setError]=useState("");
  const [loading,setLoading]=useState(true);
  const params=new URLSearchParams({topic,source,stage,page:String(page),pageSize:"15"}).toString();
  useEffect(()=>{
    const controller=new AbortController(),signal=controller.signal;
    setLoading(true);setError("");
    apiFetch<Analysis>(endpoint+"/passive?"+params,{signal}).then(value=>{
      if(!signal.aborted)setData(value);
    }).catch(e=>{if(!signal.aborted)setError(errorText(e));}).finally(()=>{if(!signal.aborted)setLoading(false);});
    return ()=>controller.abort();
  },[params,version]);
  return <div className="min-w-0 space-y-4">
    <section className={panel}>
      <div className="flex flex-wrap items-center gap-3">
        <div className="mr-auto"><h3 className="font-semibold">被动检测 · 近 24 小时</h3>
          <p className={muted}>使用 Agent 已上报的证据，不发送探测请求。仅人工确认会进入已确认。</p></div>
        {!!data?.sources.length&&<Select ariaLabel="参考知识来源" value={data.source??""} options={data.sources.map(value=>({value,label:value}))} onChange={s=>{setSource(s);turn(1);}}/>}
        <button type="button" className={action} onClick={()=>onReference(data?.source??"", "")}>知识目录</button>
        <button className={action} disabled={loading} onClick={()=>reload(v=>v+1)}>刷新分析</button>
      </div>
      {data&&<div className={muted+" break-words"}>
        {data.source?<>目录 {data.version} · 共 {data.catalog} 条，按主题归类 {data.classified} 条，含明确被动条件 {data.checks} 条。仅主题相同不计为关联。</>:"未导入知识目录，内置检测仍在运行。"}
      </div>}
    </section>
    {error?<p role="alert" className={panel}>{error}</p>:!data?<p role="status" className={panel}>正在汇总流量证据…</p>:<>
      <div className="grid min-w-0 gap-3 lg:grid-cols-2">
        <div className={panel}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold">攻击事件</h3>
            {onAttacks&&<button className={action} onClick={onAttacks}>查看攻击事件</button>}
          </div>
          <p>尝试 {data.attacks.attempt}　已拦截 {data.attacks.blocked}　有影响证据 {data.attacks.impact}</p>
          <p className={muted}>请求命中或返回成功状态码，均不足以证明攻击成功。</p>
        </div>
        <details className={panel}>
          <summary className="cursor-pointer font-semibold">组件与服务 · {data.inventory.length} 项</summary>
          <p className={muted}>节点上报仅说明本机服务类型。资产服务名可登记为 产品@版本，未知版本不推断受影响范围。</p>
          <div className="max-h-52 space-y-2 overflow-y-auto">
            {data.inventory.map((c,i)=><p key={i} className="break-all text-xs">{c.product} · {c.version??"版本待核实"}　{c.source} · {c.scope}</p>)}
          </div>
        </details>
      </div>
      <section className={panel}>
        <div className="flex flex-wrap items-center gap-2">
          <Select ariaLabel="检测主题" value={topic} options={topicOptions} onChange={s=>{setTopic(s);turn(1);}}/>
          {Object.entries({watch:stages.watch,suspected:stages.suspected,confirmed:stages.confirmed}).map(([key,name])=>
            <button key={key} className={action+" aria-pressed:bg-cyan-500/10"} aria-pressed={stage===key} onClick={()=>{setStage(stage===key?"":key);turn(1);}}>
              {name} {data.counts[key as Stage]}</button>)}
        </div>
        <p className={muted}>按风险事实汇总保留的证据，同一时刻只计一次。已修复、已接受与误报不再列出。</p>
        {!data.rows.length&&<p className={muted}>当前范围暂无可复核的流量证据。请核对采集状态或切换筛选条件。</p>}
        <PageViewport {...data.pagination} loading={loading} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(row=><div key={row.id} className="flex flex-wrap items-center gap-3 py-4">
            <div className="min-w-0 flex-1 basis-64 space-y-1">
              <div className="flex flex-wrap gap-2 font-medium">
                <span className="rounded bg-cyan-500/10 px-2 py-0.5 text-xs text-cyan-800 dark:text-cyan-300">{stages[row.stage]}</span>{row.name}
              </div>
              <p className="break-all font-mono text-xs">{row.method} {row.host}{row.path}</p>
              <p className={muted}>{row.topic?topics[row.topic]+" · ":""}{row.count} 次证据 · 最近 {formatDateTime(row.last)}</p>
              {row.matches>0&&<details className={muted}>
                <summary className="cursor-pointer">符合 {row.matches} 条被动条件 · 待核对适用范围</summary>
                {row.suggestions.map(item=><p className="mt-2 break-words" key={item.id}>{item.id} · {item.name}　{item.remediation}</p>)}
              </details>}
            </div>
            {row.references>0&&<button className={action} onClick={()=>onReference(data.source??"",row.topic??"")}>同类参考 {row.references}</button>}
            {onFact&&<button className={primary} onClick={()=>onFact(row.id)}>查看证据与处置</button>}
          </div>)}
        </PageViewport>
        <Pagination page={data.pagination.page} pageSize={data.pagination.pageSize} total={data.pagination.total} onPageChange={turn}/>
      </section>
    </>}
  </div>;
}
