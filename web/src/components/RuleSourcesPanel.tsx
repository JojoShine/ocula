"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowLeft, Download, FileJson, RefreshCw, Rss, Upload } from "lucide-react";
import { appPath } from "@/lib/app-path";
import { apiFetch, formatDateTime, type PaginationMeta } from "@/lib/ui-types";
import { RulesWhitelistsPanel } from "./RulesWhitelistsPanel";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { DataTable } from "./ui/DataTable";
import { Input } from "./ui/Input";
import { Pagination } from "./ui/Pagination";
import { Select } from "./ui/Select";

type Source = {
  id:string; name:string; url:string|null; enabled:boolean; revision:number; version:number;
  bytes:number; checkedAt:string; syncedAt:string; lastError:string|null; _count:{rules:number};
};
type Result = {sources:Source[]; pagination:PaginationMeta};
type Delta = {added:number;updated:number;removed:number};
const endpoint = "/api/v1/rule-sources";
const sample = appPath(endpoint+"/example");
const panel = "min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";
const action = "inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700 dark:hover:border-cyan-500";
const muted = "text-xs leading-5 text-slate-500 dark:text-slate-400";

async function readFile(file?: File) {
  if (!file?.size) throw new Error("请选择 JSON 规则包");
  if (file.size > 256*1024) throw new Error("文件超过 256 KB");
  return file.text();
}

export function RuleSourcesPanel({onBack}:{onBack:()=>void}) {
  const [kind,setKind] = useState("subscribe");
  const [name,setName] = useState("");
  const [url,setUrl] = useState("");
  const [file,setFile] = useState<File>();
  const picker = useRef<HTMLInputElement>(null);
  const update = useRef<HTMLInputElement>(null);
  const [target,setTarget] = useState<Source>();
  const [selected,setSelected] = useState<Source>();
  const [result,setResult] = useState<Result>();
  const [page,setPage] = useState(1);
  const [size,setSize] = useState(10);
  const [refresh,reload] = useState(0);
  const [busy,setBusy] = useState(false);
  const [notice,setNotice] = useState("");
  const [error,setError] = useState("");

  useEffect(()=>{
    const controller = new AbortController();
    apiFetch<Result>(endpoint+"?page="+page+"&pageSize="+size,{signal:controller.signal})
      .then(data=>{ if (!controller.signal.aborted) {setResult(data);setPage(data.pagination.page);} })
      .catch(e=>{ if (!controller.signal.aborted) setError(e.message); });
    return ()=>controller.abort();
  },[page,size,refresh]);

  async function run(command:string, source?:Source, upload?:File) {
    setBusy(true); setError(""); setNotice("");
    try {
      const input = source ? {id:source.id,revision:source.revision} : {name,...(command==="subscribe" && {url})};
      const text = command==="import" || (command==="sync" && !source?.url) ? await readFile(upload) : undefined;
      const {delta} = await apiFetch<{delta?:Delta|null}>(endpoint,{
        method:"POST",body:JSON.stringify({action:command,...input,text}),
      });
      if (!source) {
        setName("");setUrl("");setFile(undefined);setPage(1);
        setNotice("已添加 " + delta?.added + " 条观察规则。来源已暂停，核对规则后可启用。");
      } else if (command==="sync") {
        setNotice(delta ? `新增 ${delta.added} 条，更新 ${delta.updated} 条，移除 ${delta.removed} 条。新增和更新的规则均为观察模式。` : "已是最新版本，规则未变更。");
      } else {
        setNotice(source.name + (command==="enable" ? " 已启用" : command==="pause" ? " 已暂停" : " 已卸载"));
      }
    } catch(e) { setError(e instanceof Error ? e.message : "操作失败"); }
    finally { setBusy(false); reload(n=>n+1); }
  }

  if (selected) return <div className="space-y-4">
    <div className="flex flex-wrap items-center gap-3">
      <button className={action} onClick={()=>{setSelected(undefined);reload(n=>n+1);}}><ArrowLeft size={14}/>返回规则源</button>
      <strong className="break-all text-sm">{selected.name} · v{selected.version}</strong>
      <span className={muted}>{selected.enabled ? "更新过的规则会重新进入观察模式" : "来源已暂停，单条规则开关在来源启用后生效"}</span>
    </div>
    <RulesWhitelistsPanel sourceId={selected.id}/>
  </div>;

  return <div className="space-y-4">
    <button type="button" className={action} onClick={onBack}><ArrowLeft size={14}/>返回规则库与白名单</button>
    <form className={panel+" space-y-4"} onSubmit={e=>{e.preventDefault();void run(kind,undefined,file);}}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold"><Rss size={16} className="text-cyan-600 dark:text-cyan-400"/>添加外部规则源</h3>
        <a className={action} href={sample} download="ocula-rules.json"><Download size={14}/>下载 JSON 示例</a>
      </div>
      <div className="grid items-end gap-3 text-xs text-slate-600 sm:grid-cols-2 xl:grid-cols-[10rem_14rem_minmax(0,1fr)_auto] dark:text-slate-300">
        <div>接入方式<Select className="mt-1.5 w-full" ariaLabel="接入方式" value={kind} onChange={setKind}
          options={[{value:"subscribe",label:"HTTPS 订阅"},{value:"import",label:"离线导入"}]}/></div>
        <label>来源名称<Input required maxLength={60} className="mt-1.5" value={name} onChange={e=>setName(e.target.value)} placeholder="如：业务数据保护"/></label>
        {kind==="subscribe" ? <div>
          <div className="flex justify-between gap-2"><label htmlFor="feed-url">订阅地址</label>
            <button type="button" className="text-cyan-700 hover:underline dark:text-cyan-300" onClick={()=>{
              setUrl(window.location.origin+sample);if (!name) setName("Ocula 示例规则源");
            }}>填入示例</button></div>
          <Input id="feed-url" type="url" required maxLength={1024} className="mt-1.5" placeholder="https://example.org/rules.json" value={url} onChange={e=>setUrl(e.target.value)}/>
        </div> : <div>规则包
          <Input type="file" className="hidden" accept=".json,application/json" ref={picker} onChange={e=>{setFile(e.target.files?.[0]);e.target.value="";}}/>
          <button type="button" className={action+" mt-1.5 flex !h-9 w-full"} onClick={()=>picker.current?.click()}><FileJson size={15}/><span className="truncate">{file?.name||"选择 JSON 文件"}</span></button>
        </div>}
        <button type="submit" disabled={busy} className="h-9 rounded-lg bg-cyan-700 px-4 text-sm font-medium text-white hover:bg-cyan-600 disabled:opacity-50">{kind==="subscribe" ? "添加订阅" : "导入规则包"}</button>
      </div>
      <p className={muted}>支持 Ocula v1 敏感字段阈值规则。最多 20 个源，每源 200 条、256 KB。新源默认暂停，启用后由 Ocula 以观察模式检测新流量。
        {kind==="subscribe" ? " 仅支持公网 HTTPS 直链，不带密钥、参数或跳转。启用后每天检查更新。" : " 更新时请选择同一来源的更高版本文件。"}</p>
    </form>
    {error && <p role="alert" className="text-sm text-rose-600 dark:text-rose-300">{error}</p>}
    {notice && <p role="status" className="text-sm text-emerald-700 dark:text-emerald-300">{notice}</p>}
    <section className={panel}>
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold">外部规则源（{result?.pagination.total ?? "—"}）</h3>
        <button disabled={busy} className={action} onClick={()=>{setError("");setNotice("");reload(n=>n+1);}}><RefreshCw size={14}/>刷新</button>
      </div>
      <Input type="file" className="hidden" accept=".json,application/json" ref={update} onChange={e=>{
        const f=e.target.files?.[0];e.target.value="";if(f && target) void run("sync",target,f);
      }}/>
      <DataTable pagination={{page,pageSize:size,total:result?.pagination.total??0}} label="外部规则源列表" header={<><th>来源</th><th>版本与规则</th><th>状态</th><th>最近检查</th><th className="text-right">操作</th></>}>
        {!result?.sources.length && <tr><td colSpan={5}><p className={muted+" py-8 text-center"}>{result ? "暂无规则源，可先下载示例或填入示例订阅地址" : error ? "暂时无法读取规则源" : "正在加载…"}</p></td></tr>}
        {result?.sources.map(s=><tr key={s.id}>
          <td className="max-w-xs break-all"><strong>{s.name}</strong><p className={muted}>{s.url || "离线导入"}</p></td>
          <td className="whitespace-nowrap tabular-nums">v{s.version} · {s._count.rules} 条<p className={muted}>{(s.bytes/1024).toFixed(1)} KB</p></td>
          <td><span className={"whitespace-nowrap rounded-md px-2 py-1 text-xs font-medium "+(s.enabled ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : "bg-slate-100 dark:bg-slate-800")}>{s.enabled?"已启用":"已暂停"}</span></td>
          <td className={muted+" max-w-52"}><span className="whitespace-nowrap">{formatDateTime(s.checkedAt)}</span>
            {s.lastError && <p className="text-rose-600 dark:text-rose-300">{s.lastError}，仍保留 v{s.version}</p>}</td>
          <td><div className="flex flex-wrap justify-end gap-1.5 whitespace-nowrap">
            <button className={action} onClick={()=>setSelected(s)} disabled={busy}>查看规则</button>
            <button className={action} disabled={busy} onClick={()=>{if(s.url) void run("sync",s);else{setTarget(s);update.current?.click();}}}>
              {s.url ? <><RefreshCw size={13}/>同步</> : <><Upload size={13}/>更新</>}</button>
            <button className={action} disabled={busy} onClick={()=>void run(s.enabled?"pause":"enable",s)}>{s.enabled?"暂停":"启用"}</button>
            <ConfirmButton compact disabled={busy} title="卸载规则源" target={s.name}
              description={`停止同步和检测，移除该源的 ${s._count.rules} 条规则。已有风险事实及证据会保留，重新接入需重新设置规则开关。`}
              confirmLabel="确认卸载" onConfirm={()=>void run("uninstall",s)}>卸载</ConfirmButton>
          </div></td>
        </tr>)}
      </DataTable>
      <Pagination className="mt-3" label="外部规则源分页" total={result?.pagination.total??0} page={page} pageSize={size} onPageChange={setPage} onPageSizeChange={setSize}/>
    </section>
  </div>;
}
