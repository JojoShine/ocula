"use client";

import { useState } from "react";
import { Activity, CheckCircle2, LoaderCircle } from "lucide-react";
import { parseEntry } from "@/lib/business-setup";
import { apiFetch } from "@/lib/ui-types";
import { Checkbox, Input } from "./ui/Input";

type Props = {suggestion:{url:string;inferred:boolean}|null} & (
  {id:string;onEnabled:()=>void} | {selected:string;onSelect:(url:string)=>void}
);
type Result = {ok:boolean;message:string;ms:number;status?:number;existing:boolean};
const button="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";

function hint(status?:number) {
  if (status===401 || status===403) return "请选择无需登录的只读入口。";
  if (status===404) return "请核对应用目录和路径末尾的斜杠。";
  if (status && status>=500) return "请检查后端服务或网关。";
  if (status && status>=300 && status<400) return "收到重定向，未跟随。建议改用最终地址。";
  return "";
}

export function BusinessCheckSetup(props:Props) {
  const {suggestion} = props;
  const [custom,edit] = useState(!suggestion);
  const [url,setUrl] = useState(suggestion?.url??"");
  const [result,show] = useState<Result>();
  const [error,warn] = useState("");
  const [pending,setPending] = useState("");
  const target = parseEntry(url);
  const busy = !!pending;
  function reset(value:string) {
    setUrl(value);show(undefined);warn("");
    if ("onSelect" in props) props.onSelect("");
  }
  async function submit(action:"testCheck"|"enableCheck") {
    if (!target || busy) return;
    const enable = action==="enableCheck";
    setPending(action);reset(url);
    try {
      const data = await apiFetch<Result>("/api/v1/businesses",{method:"POST",
        body:JSON.stringify({action,checkUrl:target.url,id:enable && "id" in props?props.id:undefined})});
      if (enable && "onEnabled" in props) props.onEnabled();
      else show(data);
    } catch (e) {warn(e instanceof Error?e.message:"检查失败，请稍后重试。");}
    finally {setPending("");}
  }
  return <div className="min-w-0 space-y-2 rounded-lg border border-slate-200 bg-white p-3 text-sm dark:border-slate-700 dark:bg-slate-900">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="inline-flex items-center gap-2 font-medium"><Activity size={15} className="text-cyan-600 dark:text-cyan-400"/>
        {custom?"自定义检查地址":"推荐检查地址"}</span>
      {suggestion && <button type="button" disabled={busy} className="text-xs text-cyan-700 hover:underline dark:text-cyan-300"
        onClick={()=>{edit(!custom);reset(suggestion.url);}}>{custom?"使用推荐地址":"自定义配置"}</button>}
    </div>
    {custom ? <Input aria-label="检查地址" disabled={busy} autoComplete="off" placeholder="https://example.com/app/health"
      maxLength={2048} value={url} onChange={e=>reset(e.target.value)}
      onKeyDown={e=>{if (e.key==="Enter" && !e.nativeEvent.isComposing) {e.preventDefault();void submit("testCheck");}}}/> :
      <div className="flex flex-wrap items-center gap-2">
        <code className="break-all text-xs">{url}</code>
        {suggestion?.inferred && <span className="text-xs text-amber-700 dark:text-amber-300">由 API 规则推测，请核对</span>}
      </div>}
    <p className="break-normal text-xs leading-5 text-slate-500 dark:text-slate-400">
      {custom && "仅用于监控，不改变业务入口或 API 归属。"}请选择可匿名读取的业务页面或健康接口。测试发送一次 GET，HTTP 200–399 通过，不跟随跳转。
    </p>
    {custom && url.trim() && !target && <p className="text-xs text-amber-700 dark:text-amber-300">请填完整 HTTP(S) 地址，不含账号、参数、片段或通配符。</p>}
    <div className="flex flex-wrap items-center gap-3">
      <button type="button" disabled={busy || !target} className={button} onClick={()=>void submit("testCheck")}>
        {busy && <LoaderCircle size={14} className="motion-safe:animate-spin"/>}
        {pending==="enableCheck"?"正在开启…":busy?"正在测试…":result?"重新测试":"测试地址"}
      </button>
      {result && <span role="status" className={"inline-flex items-center gap-1 text-xs "+(result.ok?"text-emerald-700 dark:text-emerald-300":"text-rose-700 dark:text-rose-300")}>
        {result.ok && <CheckCircle2 size={14}/>}{result.ok?"测试通过":"未通过"} · {result.message} · {result.ms} ms　{hint(result.status)}
      </span>}
      {error && <span role="alert" className="text-xs text-rose-700 dark:text-rose-300">{error}</span>}
    </div>
    {result?.ok && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-2 dark:border-slate-700">
      <span className="text-xs leading-5">{result.existing?"确认时复测并关联已有检查，保留原有采样。":"开启时复测一次，通过后每分钟检查一次。"}</span>
      {"id" in props ?
        <button type="button" className="rounded-lg bg-cyan-700 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-600"
          onClick={()=>void submit("enableCheck")}>{result.existing?"关联已有检查":"一键开启监控"}</button> :
        <label className="flex items-center gap-2 text-sm"><Checkbox checked={!!props.selected}
          onChange={e=>props.onSelect(e.target.checked?target!.url:"")}/>{result.existing?"保存时关联检查":"保存时开启监控"}</label>}
    </div>}
  </div>;
}
