"use client";
import { useEffect, useState } from "react";
import { apiFetch, getDataTypeLabel } from "@/lib/ui-types";
import { Checkbox, Input } from "./ui/Input";
import { Pagination } from "./ui/Pagination";

const labels:Record<string,string>={all:"全部",active:"有效",confirmed:"已确认",pending:"待复核",excluded:"已排除"};
const direction:Record<string,string>={request_body:"请求体",response_body:"响应体",header:"请求头",query:"请求参数"};
type Result={
  counts:{state:string;physical:number;labels:number;apis:number}[];
  pageSize:number;
  items:{id:string;reviewRevision:number;reviewState:string;reviewReason:string|null;dataType:string;jsonPath:string;
    direction:string;lastSeenAt:string;hitCount:number;maxBatchCount:number;level:string;agent?:string;business?:string;
    detectorVersion:string|null;concern:string|null;risks:number;logicalId:string;history?:{actor:string;createdAt:string};
    endpoint:{observedPort:number;normalizedPath:string;method:string}}[];
};
const control="rounded-lg border border-slate-200 px-3 py-2 disabled:opacity-50 dark:border-slate-700 aria-pressed:border-cyan-500 aria-pressed:text-cyan-600 dark:aria-pressed:text-cyan-400";
const path="/api/v1/assets/fields";
export function FieldReview({assetId,refresh}:{assetId:string;refresh:()=>void}){
  const [open,toggle]=useState(false);
  const [state,filter]=useState("all");
  const [page,turn]=useState(1);
  const [revision,reload]=useState(0);
  const [data,set]=useState<Result>();
  const [selected,select]=useState<string[]>([]);
  const [reason,describe]=useState("");
  const [busy,save]=useState(false);
  const [error,fail]=useState("");
  useEffect(()=>{
    set(undefined);select([]);fail("");describe("");
    if(!open)return;
    const c=new AbortController();
    apiFetch<Result>(path+"?"+new URLSearchParams({assetId,state,page:String(page)}),{signal:c.signal})
      .then(r=>{if(!c.signal.aborted)set(r);})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"复核列表读取失败");});
    return ()=>c.abort();
  },[assetId,state,page,open,revision]);
  const count=data?.counts.find(x=>x.state===state);
  const change=async(next:string)=>{
    if(!data||!reason.trim()||!selected.length)return;
    const fields=data.items.filter(f=>selected.includes(f.id)).map(f=>({id:f.id,revision:f.reviewRevision}));
    save(true);fail("");
    try{
      await apiFetch(path,{method:"POST",body:JSON.stringify({assetId,state:next,fields,reason})});
      refresh();turn(1);reload(x=>x+1);
    }catch(e){fail(e instanceof Error?e.message:"复核失败");}
    finally{save(false);}
  };
  return <section className="space-y-3 rounded-xl border border-slate-200 p-4 text-xs dark:border-slate-800">
    <button className="flex w-full justify-between text-sm font-semibold" aria-expanded={open} onClick={()=>toggle(!open)}>
      敏感字段复核 <span>{open?"收起":"展开查看历史与待复核项"}</span></button>
    {open&&<>
      <div className="flex flex-wrap gap-2">{["all","active","pending","excluded"].map(s=>
        <button className={control} key={s} disabled={busy} aria-pressed={s===state} onClick={()=>{filter(s);turn(1);}}>
          {labels[s]} {data?data.counts.find(x=>x.state===s)?.physical??0:"…"}</button>)}
        <button className={control} disabled={busy} onClick={()=>reload(x=>x+1)}>刷新</button></div>
      {error&&<p role="alert" className="text-rose-500">{error}</p>}
      {data&&<>
        <p>{count?.physical??0} 个物理字段 · {count?.labels??0} 个逻辑标签 · 涉及 {count?.apis??0} 个逻辑 API</p>
        <p className="leading-5 text-slate-500">仅修改勾选端口、方向、路径与类型。历史峰值和行为窗口无法逐条重算。关联风险按证据估计，旧记录需核对方向，独立证据仍保留。</p>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">{data.items.map(f=>
          <label key={f.id} className="flex cursor-pointer items-start gap-3 py-3 leading-5">
            <Checkbox disabled={busy} checked={selected.includes(f.id)} onChange={()=>select(ids=>ids.includes(f.id)?ids.filter(i=>i!==f.id):[...ids,f.id])}/>
            <span className="min-w-0 flex-1 break-all">
              <strong title={f.logicalId}>{f.business||"未归属"} · {f.endpoint.method} {f.endpoint.normalizedPath} · 端口 {f.endpoint.observedPort||"未知"}</strong>
              <span className="block">{getDataTypeLabel(f.dataType)} · {direction[f.direction]??f.direction} · {f.jsonPath} · {f.level} · {labels[f.reviewState]} · {f.risks} 条可能关联风险</span>
              <span className="block text-slate-500">{f.agent||"来源未记录"} · {new Date(f.lastSeenAt).toLocaleString()} · 命中 {f.hitCount} 次 · 历史峰值 {f.maxBatchCount} · {f.detectorVersion||"旧版未记录"}</span>
              {f.concern&&<span className="block text-amber-600 dark:text-amber-400">{f.concern} · {f.reviewState==="confirmed"?"已人工确认":/编号|配置|追踪/.test(f.concern)?"建议核实后排除":"需核实原字段"}</span>}
              {!f.concern&&f.reviewState==="active"&&<span>建议保留</span>}
              {f.history&&<span className="block">{f.history.actor} · {new Date(f.history.createdAt).toLocaleString()} · {f.reviewReason}</span>}
            </span>
          </label>)}</div>
        {selected.length>0&&<div className="space-y-3">
          <Input value={reason} maxLength={300} placeholder="填写判断依据，请勿填写原始敏感值" onChange={e=>describe(e.target.value)}/>
          <div className="flex flex-wrap items-center gap-2">已选 {selected.length} 项
            {Object.entries({confirmed:"确认类型",pending:"转待复核",excluded:"标记误识别",active:"恢复有效"}).map(([k,v])=>
              <button key={k} className={control} disabled={busy||!reason.trim()} onClick={()=>void change(k)}>{v}</button>)}</div>
        </div>}
        <Pagination page={page} pageSize={data.pageSize} total={count?.physical??0} compact onPageChange={turn}/>
      </>}
    </>}
  </section>;
}
