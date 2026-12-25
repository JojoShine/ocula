"use client";

import { useEffect, useState } from "react";
import { FileSpreadsheet, Search } from "lucide-react";
import { apiFetch, type PaginationMeta } from "@/lib/ui-types";
import { useReadOnly } from "@/lib/read-only";
import { describeFailure, describeDuration } from "@/lib/ssh-diagnostic";
import { inventoryStatus, type HostEntry, type InventoryItem, type InventoryStatus } from "@/lib/host-inventory";
import { HostTagEditor, HostTagList, HostTagSelect } from "./HostTags";
import { Input } from "./ui/Input";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination } from "./ui/Pagination";
import { Select } from "./ui/Select";

const endpoint="/api/v1/devices/inventory";
const primary="rounded-lg bg-cyan-700 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-600 disabled:opacity-50";
const muted="text-xs text-slate-500 dark:text-slate-400";
const colors:Record<InventoryStatus,string>={
  待接入:"text-amber-700 dark:text-amber-300",监控正常:"text-emerald-700 dark:text-emerald-300",
  连接异常:"text-rose-700 dark:text-rose-300",已暂停:"text-slate-500 dark:text-slate-400",
};
type Preview={entries:HostEntry[];skipped:number;issues:string[]};

function tagsFor(item:InventoryItem) {
  return item.pending?.hostTags??[...new Set(item.sources.flatMap(s=>s.hostTags))];
}

type InventoryPage={
  items:InventoryItem[];
  pagination:PaginationMeta;
  tags:string[];
  statusCounts:Record<string,number>;
  totalHosts:number;
};

export function HostInventory({refresh,canConnect,connect,detail}:{
  refresh:number;canConnect:boolean;connect:(entry:HostEntry)=>void;detail:(id:string)=>void;
}){
  const readOnly=useReadOnly();
  const [data,setData]=useState<InventoryPage>();
  const [revision,reload]=useState(0);
  const [preview,setPreview]=useState<Preview>();
  const [busy,setBusy]=useState(false);
  const [loadError,setLoadError]=useState(false);
  const [error,setError]=useState(""),[message,setMessage]=useState("");
  const [tag,setTag]=useState("");
  const [search,setSearch]=useState(""),[appliedSearch,setAppliedSearch]=useState(""),[status,setStatus]=useState("");
  const [page,setPage]=useState(1),[size,setSize]=useState(10);
  useEffect(()=>{
    const t=setTimeout(()=>{setAppliedSearch(search.trim());setPage(1);},250);
    return ()=>clearTimeout(t);
  },[search]);
  useEffect(()=>{
    const controller=new AbortController();
    const params=new URLSearchParams({
      page:String(page),pageSize:String(size),
      ...(status?{status}:{}),...(tag?{tag}:{}),...(appliedSearch?{search:appliedSearch}:{}),
    });
    async function load(){
      try{
        const result=await apiFetch<InventoryPage>(endpoint+"?"+params.toString(),{signal:controller.signal,cache:"no-store"});
        if(!controller.signal.aborted){setData(result);setLoadError(false);}
      }catch{ if(!controller.signal.aborted) setLoadError(true); }
    }
    void load();
    const timer=setInterval(load,30000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[refresh,revision,page,size,status,tag,appliedSearch]);
  const additions=preview?.entries??[];
  async function read(file:File){
    setBusy(true);setMessage("");setError("");setPreview(undefined);
    try{
      const {readInventory}=await import("@/lib/inventory-xlsx");
      setPreview(await readInventory(file));
    }catch(e){setError(e instanceof Error?e.message:"工作表读取失败。");}
    finally{setBusy(false);}
  }
  async function save(id?:string){
    setBusy(true);setError("");setMessage("");
    try{
      const result=await apiFetch<{added:number;skipped:number}>(endpoint,{method:"POST",
        body:JSON.stringify(id?{action:"remove",id}:{action:"register",entries:additions})});
      setMessage(id?"已移除待接入记录。":"已登记 "+result.added+" 台，跳过已存在 "+result.skipped+" 台。未发起 SSH 连接。");
      if(!id){setPreview(undefined);setStatus("待接入");setTag("");setSearch("");setAppliedSearch("");setPage(1);}
      reload(n=>n+1);
    }catch(e){setError(e instanceof Error?e.message:"操作失败，请刷新。");}
    finally{setBusy(false);}
  }
  const tags=data?.tags??[];
  const rows=data?.items??[];
  const total=data?.pagination.total??0;
  const current=data?.pagination.page??page;
  const options=["",...Object.keys(colors)].map(value=>({value,label:(value||"全部状态")+" · "+
    (data?.statusCounts?.[value]??"—")}));
  return <div className="space-y-4 text-sm">
    <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <h3 className="font-semibold">主机台账 · {data?.totalHosts??"—"} 台</h3>
          <p className={muted}>按 IP 合并监控来源。导入只登记主机，不连接 SSH，不覆盖已有配置。</p>
        </div>
        {!readOnly && <label className={primary+" inline-flex cursor-pointer items-center gap-2 focus-within:ring-2"}>
          <FileSpreadsheet size={16}/>{busy?"正在处理…":"导入 Excel"}
          <input className="sr-only" type="file" accept=".xlsx" disabled={busy||!data}
            onChange={e=>{const file=e.target.files?.[0];e.target.value="";if(file) void read(file);}}/>
        </label>}
      </div>
      <p className={muted}>首张表使用「IP」或「资产清单」列，每行一个 IPv4。可选「设备名称 / 业务名称」和「SSH 端口」（默认 22）。仅登记在用且无需回收的主机。每次最多 1000 台。</p>
      {preview && <div className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-700">
        <p>识别有效主机 <b>{additions.length}</b> 台（提交时自动跳过已登记主机） · 表内重复或停用等 {preview.skipped} 行 · 无效 {preview.issues.length} 行</p>
        {preview.issues.length>0 && <p className="max-h-24 overflow-auto text-amber-600">{preview.issues.join("，")}</p>}
        <div className="max-h-52 overflow-auto">{additions.map(e=><p key={e.host} className="flex justify-between gap-3 py-1">
          <span className="break-all">{e.name}</span><span className="font-mono">{e.host}:{e.port}</span></p>)}</div>
        <div className="flex gap-4"><button className={primary} disabled={busy||loadError||!additions.length} onClick={()=>void save()}>确认登记（自动去重）</button>
          <button disabled={busy} onClick={()=>setPreview(undefined)}>取消</button></div>
      </div>}
      {loadError && <p role="alert" className="text-rose-500">台账读取失败，请刷新。</p>}
      {message && <p role="status" className="text-cyan-700 dark:text-cyan-300">{message}</p>}
      {error && <p role="alert" className="text-rose-500">{error}</p>}
    </section>
    <div className="flex flex-wrap items-center gap-3">
      <Input containerClassName="min-w-0 flex-1 basis-52" leftIcon={<Search size={16}/>} aria-label="搜索主机" placeholder="搜索设备名称或 IP"
        value={search} onChange={e=>setSearch(e.target.value)}/>
      <HostTagSelect value={tag} options={tags} onChange={t=>{setTag(t);setPage(1);}}/>
      <Select className="w-44" ariaLabel="监控状态" value={status} options={options} onChange={s=>{setStatus(s);setPage(1);}}/>
    </div>
    <div className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
      {!rows.length && <p className="p-5">{!data?"正在读取台账…":"暂无符合条件的主机"}</p>}
      {rows.map(item=>{
        const state=inventoryStatus(item),p=item.pending,f=item.lastFailure;
        return <div key={item.host||item.sources[0].id} className="grid items-center gap-3 p-4 md:grid-cols-[minmax(0,1fr)_8rem_minmax(14rem,auto)]">
          <div className="min-w-0"><strong className="break-all">{item.name}</strong>
            <p className={muted+" mt-1 break-all font-mono"}>{[item.host,...item.sources.map(s=>s.address)].filter(Boolean).join(" · ")||"未关联 IP"}{p?" · SSH "+p.port:""}</p>
            {!p && <HostTagList tags={tagsFor(item)}/>}</div>
          <span className={colors[state]}>{state}</span>
          <div className="flex flex-wrap items-center gap-3 md:justify-end">
            {p?(!readOnly && <><button className={primary} disabled={!canConnect||busy} onClick={()=>connect(p)}>配置 SSH</button>
              <ConfirmButton compact disabled={busy} title="移除待接入记录？" target={p.name+" · "+p.host}
                description="仅移除这条登记，不操作目标主机。" confirmLabel="移除登记" onConfirm={()=>void save(p.id)}>移除</ConfirmButton></>):
              item.sources.map(s=><button key={s.id} className="rounded-lg border border-slate-300 px-3 py-2 hover:border-cyan-500 dark:border-slate-700"
                onClick={()=>detail(s.id)}>{s.label} <span className={"text-xs "+colors[s.status]}>{s.status}</span></button>)}
          </div>
          {p && <div className="min-w-0 md:col-span-3">
            {readOnly ? <HostTagList tags={p.hostTags}/> : <HostTagEditor id={"pending-"+p.id} tags={p.hostTags} options={tags} saved={()=>reload(n=>n+1)}/>}
          </div>}
          {f && <p className="break-words text-xs leading-5 text-amber-700 dark:text-amber-300 md:col-span-3">
            <strong>最近接入失败</strong> · {new Date(f.at).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai"})} · 端口 {f.port} · 耗时 {describeDuration(f.durationMs)}
            <span className="ml-2">{describeFailure(f.stage,f.code)}</span>
          </p>}
          {item.sources.map(s=>s.lastError && <p key={s.id} className="text-xs text-rose-600 dark:text-rose-300 md:col-span-3">
            {s.label} · 定时采集失败 · {s.lastError}
          </p>)}
        </div>;
      })}
    </div>
    <Pagination label="主机台账分页" page={current} pageSize={size} total={total} onPageChange={setPage} onPageSizeChange={n=>{setSize(n);setPage(1);}}/>
  </div>;
}
