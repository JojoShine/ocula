"use client";

import {useEffect,useRef,useState} from "react";
import {createPortal} from "react-dom";
import {Ban} from "lucide-react";
import {useReadOnly} from "@/lib/read-only";
import type {WebSource} from "@/lib/review";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import {preferredGuardSite,rememberGuardSite,readGuardSites,refreshGuardSites,useGuardSites} from "./useGuardSites";
import {ManualBlockMark} from "./ManualBlockMark";
import {Select} from "./ui/Select";
import {manualDurations,type Site} from "./IpGuardTab";

const url="/api/v1/ip-guard";
const input="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-950";
type Props={source:WebSource;reason:string};

export function SourceBlock({source,reason}:Props){
  const readOnly=useReadOnly();
  if(readOnly||source.mode==="protected"||source.mode==="unverified")return null;
  return <SourceAction key={source.host+"/"+source.ip} source={source} reason={reason}/>;
}

function blockStatus(site:Site,entry:Site["entries"][number]){
  const {mode}=entry;
  const nginx=entry.nginxSynced??site.nginxSynced;
  if(mode==="allow")return "白名单";
  if(!site.online)return "入口离线，封禁待确认";
  if((entry.synced??site.synced)||(mode==="nginx"&&nginx))return "已封禁";
  if(nginx)return "Nginx 已生效，防火墙待确认";
  return "封禁已提交，等待同步";
}

export function BlockSummary({source}:{source:WebSource}){
  const state=useGuardSites();
  const host=source.host.toLowerCase();
  const site=state?.sites.find(s=>s.host===host);
  const mark=!site&&state?.marks?.find(m=>m.host===host&&m.ip===source.ip);
  if(mark)return <span className="text-cyan-700 dark:text-cyan-300"> · 手动{mark.blocked?"已封禁":"未封禁"}</span>;
  const entry=site?.entries.find(e=>e.ip===source.ip);
  return site&&entry?<span className="text-cyan-700 dark:text-cyan-300"> · {blockStatus(site,entry)}</span>:null;
}

function SourceAction({source,reason}:Props){
  const state=useGuardSites();
  const sites=state&&state.sites;
  const [open,setOpen]=useState(false);
  const [submitting,setSubmitting]=useState(false);
  const host=source.host.toLowerCase();
  const matched=sites?.flatMap(site=>{
    const entry=site.entries.find(e=>e.ip===source.ip);
    return entry&&(site.host===host||entry.mode!=="allow")?[{site,entry}]:[];
  })??[];
  const local=matched.some(m=>m.site.host===host);
  const canChoose=sites&&sites.length>0&&!local&&(!matched.length||sites.some(s=>!s.entries.some(e=>e.ip===source.ip)));
  return <>
    {!sites&&<span role="status" className="text-xs text-slate-500">
      {sites===null?<button type="button" onClick={e=>{e.stopPropagation();void refreshGuardSites()}}>暂无法核对封禁 · 重试</button>:"核对封禁中…"}
    </span>}
    {sites&&!sites.some(s=>s.host===host)&&<ManualBlockMark host={host} ip={source.ip}
      mark={state?.marks?.find(m=>m.host===host&&m.ip===source.ip)}/>}
    {matched.map(({site,entry})=>{
      const status=blockStatus(site,entry);
      return <span key={site.host} role="status" className={"break-words text-xs "+(status==="已封禁"?"text-cyan-700 dark:text-cyan-300":"text-amber-700 dark:text-amber-400")}>
        {site.host!==host&&site.host+" · "}{status}
        {entry.mode!=="allow"&&<> · {entry.mode==="both"?"Nginx + 防火墙":"Nginx"} · 至 {formatDateTime(entry.until)}</>}
      </span>;
    })}
    {submitting&&!matched.length&&<span role="status" className="text-xs text-amber-600">已提交，正在核对回执…</span>}
    {canChoose&&!submitting&&<button type="button" aria-label={"封禁 "+source.ip} className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-100 dark:text-rose-300 dark:hover:bg-rose-950"
      onKeyDown={e=>e.stopPropagation()} onClick={e=>{e.stopPropagation();setOpen(true)}}>
      <Ban size={13}/>{matched.length?sites?.some(s=>s.host===host)?"封禁本站":"选择其他站点":"封禁"}
    </button>}
    {open&&createPortal(<BlockDialog source={source} reason={reason} close={target=>{
      setOpen(false);
      if(target){
        rememberGuardSite(source.host,target);
        setSubmitting(true);
        void refreshGuardSites().finally(()=>setSubmitting(false));
      }
    }}/>,document.body)}
  </>;
}

function BlockDialog({source,reason,close}:Props&{close:(host?:string)=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  const [sites,load]=useState<Site[]>();
  const [host,choose]=useState("");
  const [minutes,duration]=useState("60");
  const [both,firewall]=useState(false);
  const [note,edit]=useState(reason.slice(0,240));
  const [busy,lock]=useState(false);
  const [error,fail]=useState("");
  useEffect(()=>{
    const el=dialog.current!;
    el.showModal();
    const controller=new AbortController();
    readGuardSites(controller.signal).then(data=>{
      if(controller.signal.aborted)return;
      load(data.sites);
      choose(preferredGuardSite(data.sites,source.host));
    }).catch(e=>{if(!controller.signal.aborted)fail(e.message)});
    return ()=>{controller.abort();el.close()};
  },[source.host]);
  const site=sites?.find(s=>s.host===host);
  const existing=site?.entries.find(e=>e.ip===source.ip);
  const canFirewall=source.mode==="both"&&site?.firewall&&(!site.nodes.length||site.synced||site.canAppend);
  const issue=existing?.mode==="allow"?"该地址在站点白名单中":existing&&site?blockStatus(site,existing)+" · 至 "+formatDateTime(existing.until):
    !site?"":!site.online?"站点入口未连接":site.windows&&!canFirewall?"Windows 入口需要直连来源和已就绪的专用防火墙":
    site.nodes.length&&!site.nginxSynced&&!site.canAppendNginx?"等待入口确认策略，请稍后重试":"";
  const needsFirewall=site?.windows&&!both;
  async function submit(){
    if(!site||issue||busy||!note.trim()||needsFirewall||both&&!canFirewall)return;
    lock(true);fail("");
    try{
      await apiFetch(url,{method:"POST",body:JSON.stringify({action:"manualBlock",host,ip:source.ip,
        mode:both?"both":"nginx",minutes:Number(minutes),reason:note.trim(),ifAbsent:true})});
      close(host);
    }catch(e){fail(e instanceof Error?e.message:"提交失败");lock(false)}
  }
  return <dialog ref={dialog} aria-label="限时封禁来源 IP" onCancel={e=>{e.preventDefault();if(!busy)close()}}
    onClick={e=>e.stopPropagation()} onKeyDown={e=>e.stopPropagation()}
    className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-md overflow-y-auto rounded-xl bg-white p-5 text-sm text-slate-900 shadow-xl backdrop:bg-black/60 dark:bg-slate-900 dark:text-slate-100">
    <div className="space-y-4">
    <h2 className="font-semibold">限时封禁来源 IP</h2>
    <p className="break-all rounded-lg bg-slate-100 p-3 dark:bg-slate-800"><strong className="font-mono">{source.ip}</strong> → {source.host}</p>
    {!sites?!error&&<p>正在核对站点和现有策略…</p>:!sites.length?<p>暂无封禁入口，请先在 IP 封禁中接入站点。</p>:<>
      <div>执行站点
        <Select ariaLabel="执行站点" className="mt-1 w-full" value={host} disabled={busy}
          placeholder="目标未接入，请选择对应入口" options={sites.map(s=>({value:s.host,label:s.host}))}
          onChange={value=>{choose(value);firewall(false);fail("")}}/>
      </div>
      {site&&site.host!==source.host.toLowerCase()&&<p className="text-amber-600">执行站点与原目标不同，请核对流量是否经过该入口。</p>}
      {site&&<p className="text-xs">生效范围 · {site.host} · {site.nodes.map(n=>n.name).join("、")||"本站入口"}</p>}
      {issue?<p role="status">{issue}</p>:site&&<>
        <div>时长
          <Select ariaLabel="时长" className="mt-1 w-full" value={minutes} disabled={busy} options={manualDurations} onChange={duration}/>
        </div>
        <label className="block">封禁原因<input className={input} maxLength={240} value={note} disabled={busy} onChange={e=>edit(e.target.value)}/></label>
        {canFirewall&&<label className="flex items-center gap-2"><input type="checkbox" checked={both} disabled={busy} onChange={e=>firewall(e.target.checked)}/>{site.windows?"确认使用专用端口防火墙":"同时启用防火墙"}</label>}
        <p className="text-xs leading-5">{both||site.windows?"防火墙会同时拦截此来源对同一目标 IP 和端口下其他站点的访问。":"仅在所选站点的 Nginx 入口生效。"}到期自动解除，保留研判记录。</p>
      </>}
    </>}
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    <div className="flex justify-end gap-3">
      <button type="button" disabled={busy} className="rounded-lg border px-4 py-2" onClick={()=>close()}>取消</button>
      <button type="button" disabled={!site||!!issue||needsFirewall||busy||!note.trim()} onClick={submit}
        className="rounded-lg bg-rose-700 px-4 py-2 text-white disabled:opacity-40">{busy?"正在提交…":"确认封禁"}</button>
    </div>
    </div>
  </dialog>;
}
