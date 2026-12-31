"use client";

import {useEffect,useState} from "react";
import {RefreshCw,ShieldCheck} from "lucide-react";
import {apiFetch,formatDateTime,type PaginationMeta} from "@/lib/ui-types";
import {useReadOnly} from "@/lib/read-only";
import {ConfirmButton} from "./ui/ConfirmDialog";
import {Input} from "./ui/Input";
import {Pagination} from "./ui/Pagination";
import {Select} from "./ui/Select";

const url="/api/v1/ip-guard";
const panel="space-y-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const row="flex flex-wrap items-center gap-3";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="inline-flex items-center gap-2 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800";
const names={allow:"白名单",nginx:"Nginx",both:"Nginx + 防火墙"};
type Entry={synced?:boolean;nginxSynced?:boolean;ip:string;actor:string;mode:keyof typeof names;until:string|null;createdAt:string};
const issues={
  checking:"正在检查 nftables",
  helper:"防火墙执行组件不可用，请检查本机 socket 和权限",
  binary:"未找到可信的 nft 程序",
  check:"防火墙检查未通过，请核对内核、权限、入口链及超时集合",
  apply:"防火墙写入失败，请检查本机规则及权限",
};
type SyncState={firewallIssue?:keyof typeof issues|null;nginxSynced?:boolean;lastSync:string|null;online:boolean;synced:boolean;firewall:boolean};
export type Site=SyncState&{canAppend?:boolean;canAppendNginx?:boolean;windows?:boolean;host:string;nodes:(SyncState&{windows?:boolean;id:string;name:string})[];entries:Entry[];entryCount?:number;entryPagination?:PaginationMeta};
type Source={host:string;ip:string;hits:number;direct:boolean;last:string};
type Data={sources:Source[];sourcePagination?:PaginationMeta;sites:Site[];agents:{id:string;name:string;version:string|null}[]};
const durations=[{value:"15",label:"15 分钟"},{value:"60",label:"1 小时"},{value:"1440",label:"24 小时"}];
export const manualDurations=[...durations,{value:"10080",label:"7 天"}];

export default function IpGuardTab(){
  const readOnly=useReadOnly();
  const [data,setData]=useState<Data>();
  const [node,setNode]=useState("");
  const [host,setHost]=useState("");
  const [ip,setIp]=useState("");
  const [blockIp,setBlockIp]=useState("");
  const [blockReason,setBlockReason]=useState("");
  const [manualMinutes,setManualMinutes]=useState("60");
  const [minutes,duration]=useState("15");
  const [sourcePage,setSourcePage]=useState(1);
  const [sourcePageSize,setSourcePageSize]=useState(10);
  const [entryPage,setEntryPage]=useState(1);
  const [entryPageSize,setEntryPageSize]=useState(10);
  const [version,reload]=useState(0);
  const [token,show]=useState("");
  const [error,fail]=useState("");
  const [busy,lock]=useState(false);
  const refresh=()=>reload(v=>v+1);
  const current=host.trim().toLowerCase();
  const selected=data?.sites.find(s=>s.host===current);
  const options=(data?.agents??[]).filter(a=>!selected?.nodes.some(n=>n.id===a.id))
    .map(a=>({value:a.id,label:a.name+" · "+(a.version??"版本未知")}));
  const chosen=options.find(o=>o.value===node);
  useEffect(()=>{
    const controller=new AbortController();
    const qs=new URLSearchParams({
      sourcePage:String(sourcePage),sourcePageSize:String(sourcePageSize),
      entryPage:String(entryPage),entryPageSize:String(entryPageSize),
      ...(current?{site:current}:{}),
    });
    apiFetch<Data>(url+"?"+qs.toString(),{signal:controller.signal,cache:"no-store"})
      .then(result=>{if(!controller.signal.aborted){setData(result);fail("");}})
      .catch(e=>{if(!controller.signal.aborted)fail(e.message);});
    const timer=setTimeout(refresh,10000);
    return ()=>{controller.abort();clearTimeout(timer);};
  },[version,sourcePage,sourcePageSize,entryPage,entryPageSize,current]);
  useEffect(()=>{
    if(!token)return;
    const timer=setTimeout(()=>show(""),60000);
    return ()=>clearTimeout(timer);
  },[token]);
  async function update(body:object){
    lock(true);fail("");show("");
    try{
      const result=await apiFetch<{token?:string}>(url,{method:"POST",body:JSON.stringify(body)});
      if(result.token)show(result.token);
      setIp("");setBlockIp("");setBlockReason("");setNode("");refresh();
    }catch(e){fail(e instanceof Error?e.message:"操作失败");}
    finally{lock(false);}
  }
  function choose(value:string){setHost(value);setNode("");setIp("");setBlockIp("");setBlockReason("");setEntryPage(1);show("");}
  return <div className="h-full space-y-4 overflow-y-auto p-4 text-sm text-slate-900 dark:text-slate-100">
    <div className={row}>
      <ShieldCheck className="size-5 text-cyan-600"/>
      <h2 className="flex-1 font-semibold">高频 SQL 注入来源 · 最近 5 分钟</h2>
      <Select ariaLabel="封禁时长" value={minutes} onChange={duration} options={durations} className="w-32"/>
      <button className={action} onClick={refresh}><RefreshCw size={14}/>刷新</button>
    </div>
    {error&&<p role="alert" className="text-rose-600 dark:text-rose-400">{error}</p>}
    <section className={panel}>
      <p className={muted}>同一站点和 IP 至少命中 10 次才列出，最多显示前 100 项。内置规则与 CRS 按访问去重。仅管理员确认后封禁，白名单优先。</p>
      {!data?<p>正在加载…</p>:!data.sources.length&&<p className="py-4 text-center">暂无达到阈值的公网来源</p>}
      {data?.sources.map(s=>{
        const site=data.sites.find(v=>v.host===s.host);
        const labels=site?.windows?{...names,both:"入口防火墙"}:names;
        const existing=site?.entries.find(e=>e.ip===s.ip);
        return <div className={row+" border-t border-slate-200 pt-3 dark:border-slate-800"} key={s.host+"/"+s.ip}>
          <div className="min-w-0 flex-1 basis-56 break-all"><strong className="font-mono">{s.ip}</strong> · {s.hits} 次
            <p className={muted}>{s.host} · {s.direct?"直连":"经代理或直连依据不足"} · 最近 {formatDateTime(s.last)}</p>
          </div>
          {!readOnly && <button className={action} disabled={busy} onClick={()=>choose(s.host)}>{!site?"接入下方站点":existing?labels[existing.mode]+" · 管理":!site.online?"入口离线":site.nodes.length&&!site.nginxSynced&&!site.canAppendNginx?"等待节点确认":"管理站点"}</button>}
          {!readOnly && !existing&&site?.online&&(!site.nodes.length||site.nginxSynced||site.canAppendNginx)&&(["nginx","both"] as const).map(mode=>mode==="nginx"&&site.windows?null:mode==="both"&&(!s.direct||!site.firewall||(site.nodes.length>0&&!site.synced&&!site.canAppend))?null:
            <ConfirmButton compact key={mode} disabled={busy} title={"限时封禁 · "+labels[mode]} target={s.ip+" → "+s.host}
              description={"封禁 "+minutes+" 分钟。共享出口可能影响其他用户。"+(mode==="both"?"防火墙作用于专用目标 IP 和端口，请确认没有共用服务。":"仅在所选站点的 Nginx 入口生效。")}
              confirmLabel="确认封禁" onConfirm={()=>update({host:s.host,ip:s.ip,action:"block",mode,minutes:Number(minutes)})}>
              {labels[mode]} 封禁
            </ConfirmButton>)}
        </div>;
      })}
      {data?.sourcePagination && data.sourcePagination.total>0 && (
        <Pagination label="高频注入来源分页" compact page={data.sourcePagination.page} pageSize={sourcePageSize}
          pageSizeOptions={[10,20,50]} total={data.sourcePagination.total}
          onPageChange={setSourcePage} onPageSizeChange={n=>{setSourcePageSize(n);setSourcePage(1);}}/>
      )}
    </section>
    <section className={panel}>
      <h3 className="font-semibold">站点接入、手动封禁与白名单</h3>
      <p className={muted}>统一 Agent 0.5.12 起自动检查防火墙。先在入口本机启用本站配置，再按域名授权。全部节点在线后才能封禁，双层模式要求每个节点均为专用直连入口且防火墙检查通过。降级期间可继续使用 Nginx。Windows 仅支持独立授权的 WFP 入站防火墙，需专用 IP 和端口。接入说明见 deploy/guard/README.md 和 windows-agent/README.md。</p>
      {!readOnly && <div className={row}>
        <Input aria-label="站点域名" placeholder="资产域名，如 example.org" value={host} disabled={busy} onChange={e=>choose(e.target.value)}/>
        <Select ariaLabel="统一 Agent" placeholder={options.length?"选择统一 Agent":"暂无可添加的节点"} value={chosen?.value??""}
          options={options} disabled={busy||!options.length} onChange={setNode} className="min-w-48"/>
        <ConfirmButton compact title="授权统一 Agent" target={(chosen?.label??"")+" → "+current} disabled={!current||busy||!chosen}
          description="授权此节点拉取本站封禁策略。所有已授权节点共用本站策略，原独立入口凭据会失效。"
          confirmLabel="授权" onConfirm={()=>update({action:"bind",host:current,agentId:node})}>授权节点</ConfirmButton>
        {selected&&!selected.nodes.length&&<>
          <ConfirmButton compact title="重置旧版入口凭据" target={current} disabled={busy}
            description="仅供原独立入口兼容使用。旧凭据立即失效，新凭据只展示一次，60 秒后隐藏。" confirmLabel="重置"
            onConfirm={()=>update({action:"pair",host:current})}>重置旧版凭据</ConfirmButton>
          <ConfirmButton compact disabled={busy||!!(selected.entryCount??selected.entries.length)} title="撤销入口" target={current} description="撤销该站点的同步权限。" confirmLabel="撤销"
            onConfirm={()=>update({action:"disconnect",host:current})}>撤销入口</ConfirmButton>
        </>}
      </div>}
      {token&&<p className="break-all rounded-lg bg-amber-500/10 p-3"><code>{token}</code> <button className={action} onClick={()=>show("")}>隐藏</button></p>}
      <div className={row}>{data?.sites.map(s=><button key={s.host} className={action+(selected===s?" border-cyan-500 text-cyan-600":"")} disabled={busy} onClick={()=>choose(s.host)}>
        {s.host} · {!s.online?"未连接":s.synced?"已同步":s.nginxSynced?"仅 Nginx 已同步":"等待入口确认"} · {s.entryCount??s.entries.length} 条</button>)}</div>
      {selected&&<>
        {selected.nodes.map(n=><div key={n.id} className={row}>
          <strong>{n.name}</strong><span className={muted}>{!n.online?"未连接":n.synced?"已同步":n.nginxSynced?"仅 Nginx 已同步":"等待确认"} · {n.windows?"Windows WFP":n.firewall?names.both:names.nginx} · {n.lastSync?formatDateTime(n.lastSync):"尚未同步"}</span>
          {n.online&&n.firewallIssue&&<span className="text-xs text-amber-700 dark:text-amber-400">{issues[n.firewallIssue]}</span>}
          {!readOnly && <ConfirmButton compact disabled={busy} title="撤销节点授权" target={n.name+" → "+current}
            description="仅停止该节点同步本站策略。短期规则将在停止续期后约 30 秒内失效，其他节点继续执行。"
            confirmLabel="撤销授权" onConfirm={()=>update({action:"unbind",host:current,agentId:n.id})}>撤销授权</ConfirmButton>}
        </div>)}
        {!selected.nodes.length&&<p className={muted}>{selected.firewall?names.both:names.nginx} · 最近连接 {selected.lastSync?formatDateTime(selected.lastSync):"暂无"} · 过期策略自动移除，离线时请核对入口。</p>}
        {!readOnly && <div className="space-y-2 rounded-lg bg-slate-50 p-3 dark:bg-slate-950/60">
          <div className="text-xs font-medium">手动限时封禁（保留上方高频 SQL 注入阈值发现，支持按需封禁扫描/爬虫/恶意公网 IP）</div>
          <div className={row}>
            <Input aria-label="手动封禁 IP" placeholder="待封禁公网 IPv4 或 IPv6" value={blockIp} disabled={busy} onChange={e=>setBlockIp(e.target.value)}/>
            <Select ariaLabel="手动封禁时长" value={manualMinutes} onChange={setManualMinutes} options={manualDurations} className="w-28"/>
            <Input containerClassName="min-w-44 flex-1" aria-label="封禁原因" placeholder="封禁原因，如：扫描器探测 / 异常爬虫" maxLength={240} value={blockReason} disabled={busy} onChange={e=>setBlockReason(e.target.value)}/>
            {(["nginx","both"] as const).map(mode=>{
              if(selected.windows&&mode==="nginx")return null;
              const labels=selected.windows?{...names,both:"入口防火墙"}:names;
              const canFirewall=selected.firewall&&(!selected.nodes.length||selected.synced||selected.canAppend);
              if(mode==="both"&&!canFirewall)return null;
              const disabled=busy||!blockIp.trim()||!blockReason.trim()||!selected.online||(selected.nodes.length>0&&!selected.nginxSynced&&!selected.canAppendNginx);
              return <ConfirmButton compact key={mode} disabled={disabled} title={"手动限时封禁 · "+labels[mode]} target={blockIp.trim()+" → "+current}
                description={"封禁 "+manualDurations.find(d=>d.value===manualMinutes)?.label+"，原因："+blockReason.trim()+"。"+(mode==="both"?"防火墙作用于专用目标 IP 和端口，若来源经共享出口或代理请优先使用仅 Nginx。":"仅在所选站点的 Nginx 入口生效，白名单与内网地址受保护。")}
                confirmLabel="确认封禁" onConfirm={()=>update({action:"manualBlock",host:current,ip:blockIp.trim(),mode,minutes:Number(manualMinutes),reason:blockReason.trim()})}>
                {labels[mode]} 封禁
              </ConfirmButton>;
            })}
          </div>
          {(!selected.online||(selected.nodes.length>0&&!selected.nginxSynced&&!selected.canAppendNginx))&&
            <p className={muted}>当前站点入口{!selected.online?"未连接":"正在等待节点确认策略"}，恢复在线同步后即可执行手动封禁。</p>}
        </div>}
        {!readOnly && <div className={row}>
          <Input aria-label="白名单 IP" placeholder="单个 IPv4 或 IPv6" value={ip} onChange={e=>setIp(e.target.value)}/>
          <ConfirmButton compact disabled={!ip||busy} title="加入站点白名单" target={ip+" → "+current} description="该 IP 已有的封禁会被解除，移出白名单后才能再次封禁。"
            confirmLabel="加入白名单" onConfirm={()=>update({action:"allow",host:current,ip})}>加入白名单</ConfirmButton>
        </div>}
        {selected.entries.map(e=><div className={row+" border-t border-slate-200 pt-3 dark:border-slate-800"} key={e.ip}>
          <div className="min-w-0 flex-1 break-all"><strong className="font-mono">{e.ip}</strong> · {selected.windows&&e.mode==="both"?"入口防火墙":names[e.mode]}
            {e.mode!=="allow"&&<span> · {!selected.online?"入口离线":e.synced||e.mode==="nginx"&&e.nginxSynced?"已封禁":e.nginxSynced?"防火墙待确认":"等待同步"}</span>}
            <p className={muted}>{e.actor} · {e.until?"到期 "+formatDateTime(e.until):"持续保护"}</p>
          </div>
          {!readOnly && <ConfirmButton compact disabled={busy} title={e.mode==="allow"?"移出白名单":"提前解封"} target={e.ip+" → "+current}
            description="下次同步时生效，不会恢复旧策略。" confirmLabel="确认移除" onConfirm={()=>update({action:"remove",host:current,ip:e.ip,createdAt:e.createdAt})}>
            {e.mode==="allow"?"移出白名单":"提前解封"}</ConfirmButton>}
        </div>)}
        {selected.entryPagination && selected.entryPagination.total>0 && (
          <Pagination label="站点策略分页" compact page={selected.entryPagination.page} pageSize={entryPageSize}
            pageSizeOptions={[10,20,50]} total={selected.entryPagination.total}
            onPageChange={setEntryPage} onPageSizeChange={n=>{setEntryPageSize(n);setEntryPage(1);}}/>
        )}
      </>}
      {data?.sourcePagination && data.sourcePagination.total>0 && (
        <Pagination label="高频注入来源分页" compact page={data.sourcePagination.page} pageSize={sourcePageSize}
          pageSizeOptions={[10,20,50]} total={data.sourcePagination.total}
          onPageChange={setSourcePage} onPageSizeChange={n=>{setSourcePageSize(n);setSourcePage(1);}}/>
      )}
    </section>
  </div>;
}
