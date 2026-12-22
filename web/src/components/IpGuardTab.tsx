"use client";

import {useEffect,useState} from "react";
import {RefreshCw,ShieldCheck} from "lucide-react";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import {ConfirmButton} from "./ui/ConfirmDialog";
import {Input} from "./ui/Input";
import {Select} from "./ui/Select";

const url="/api/v1/ip-guard";
const panel="space-y-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const row="flex flex-wrap items-center gap-3";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="inline-flex items-center gap-2 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800";
const names={allow:"白名单",nginx:"Nginx",both:"Nginx + 防火墙"};
type Entry={ip:string;actor:string;mode:keyof typeof names;until:string|null;createdAt:string};
type Site={host:string;lastSync:string|null;online:boolean;synced:boolean;firewall:boolean;entries:Entry[]};
type Source={host:string;ip:string;hits:number;direct:boolean;last:string};
type Data={sources:Source[];sites:Site[]};
const durations=[{value:"15",label:"15 分钟"},{value:"60",label:"1 小时"},{value:"1440",label:"24 小时"}];

export default function IpGuardTab(){
  const [data,setData]=useState<Data>();
  const [host,setHost]=useState("");
  const [ip,setIp]=useState("");
  const [minutes,duration]=useState("15");
  const [version,reload]=useState(0);
  const [token,show]=useState("");
  const [error,fail]=useState("");
  const [busy,lock]=useState(false);
  const refresh=()=>reload(v=>v+1);
  const current=host.trim().toLowerCase();
  const selected=data?.sites.find(s=>s.host===current);
  useEffect(()=>{
    const controller=new AbortController();
    apiFetch<Data>(url,{signal:controller.signal,cache:"no-store"})
      .then(result=>{if(!controller.signal.aborted){setData(result);fail("");}})
      .catch(e=>{if(!controller.signal.aborted)fail(e.message);});
    const timer=setTimeout(refresh,10000);
    return ()=>{controller.abort();clearTimeout(timer);};
  },[version]);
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
      setIp("");refresh();
    }catch(e){fail(e instanceof Error?e.message:"操作失败");}
    finally{lock(false);}
  }
  function choose(value:string){setHost(value);setIp("");show("");}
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
        const existing=site?.entries.find(e=>e.ip===s.ip);
        return <div className={row+" border-t border-slate-200 pt-3 dark:border-slate-800"} key={s.host+"/"+s.ip}>
          <div className="min-w-0 flex-1 basis-56 break-all"><strong className="font-mono">{s.ip}</strong> · {s.hits} 次
            <p className={muted}>{s.host} · {s.direct?"直连":"经代理或直连依据不足"} · 最近 {formatDateTime(s.last)}</p>
          </div>
          <button className={action} disabled={busy} onClick={()=>choose(s.host)}>{!site?"接入下方站点":existing?names[existing.mode]+" · 管理":!site.online?"入口离线":"管理站点"}</button>
          {!existing&&site?.online&&(["nginx","both"] as const).map(mode=>mode==="both"&&(!s.direct||!site.firewall)?null:
            <ConfirmButton compact key={mode} disabled={busy} title={"限时封禁 · "+names[mode]} target={s.ip+" → "+s.host}
              description={"封禁 "+minutes+" 分钟。共享出口可能影响其他用户。"+(mode==="both"?"防火墙作用于专用目标 IP 和端口，请确认没有共用服务。":"仅在所选站点的 Nginx 入口生效。")}
              confirmLabel="确认封禁" onConfirm={()=>update({host:s.host,ip:s.ip,action:"block",mode,minutes:Number(minutes)})}>
              {names[mode]} 封禁
            </ConfirmButton>)}
        </div>;
      })}
    </section>
    <section className={panel}>
      <h3 className="font-semibold">站点接入与白名单</h3>
      <p className={muted}>默认关闭。按资产域名接入独立执行端。防火墙模式只用于拥有专用目标 IP 的直连站点。接入说明见仓库 deploy/guard/README.md。</p>
      <div className={row}>
        <Input aria-label="站点域名" placeholder="资产域名，如 example.org" value={host} disabled={busy} onChange={e=>choose(e.target.value)}/>
        <ConfirmButton compact title={selected?"重新配对入口":"生成入口凭据"} target={current} disabled={!current||busy||!data}
          description="凭据只展示一次，60 秒后隐藏。重新配对会立即撤销旧凭据，需同步更新执行端。" confirmLabel="生成凭据"
          onConfirm={()=>update({action:"pair",host:current})}>{selected?"重置凭据":"生成接入凭据"}</ConfirmButton>
        {selected&&<ConfirmButton compact disabled={busy||!!selected.entries.length} title="撤销入口" target={current} description="撤销该站点的同步权限。请同时停用本地执行端。" confirmLabel="撤销"
          onConfirm={()=>update({action:"disconnect",host:current})}>撤销入口</ConfirmButton>}
      </div>
      {token&&<p className="break-all rounded-lg bg-amber-500/10 p-3"><code>{token}</code> <button className={action} onClick={()=>show("")}>隐藏</button></p>}
      <div className={row}>{data?.sites.map(s=><button key={s.host} className={action+(selected===s?" border-cyan-500 text-cyan-600":"")} disabled={busy} onClick={()=>choose(s.host)}>
        {s.host} · {!s.online?"未连接":s.synced?"已同步":"等待入口确认"} · {s.entries.length} 条</button>)}</div>
      {selected&&<>
        <p className={muted}>{selected.firewall?names.both:names.nginx} · 最近连接 {selected.lastSync?formatDateTime(selected.lastSync):"暂无"} · 过期策略自动移除，离线时请核对入口。</p>
        <div className={row}>
          <Input aria-label="白名单 IP" placeholder="单个 IPv4 或 IPv6" value={ip} onChange={e=>setIp(e.target.value)}/>
          <ConfirmButton compact disabled={!ip||busy} title="加入站点白名单" target={ip+" → "+current} description="该 IP 已有的封禁会被解除，移出白名单后才能再次封禁。"
            confirmLabel="加入白名单" onConfirm={()=>update({action:"allow",host:current,ip})}>加入白名单</ConfirmButton>
        </div>
        {selected.entries.map(e=><div className={row+" border-t border-slate-200 pt-3 dark:border-slate-800"} key={e.ip}>
          <div className="min-w-0 flex-1 break-all"><strong className="font-mono">{e.ip}</strong> · {names[e.mode]}
            <p className={muted}>{e.actor} · {e.until?"到期 "+formatDateTime(e.until):"持续保护"}</p>
          </div>
          <ConfirmButton compact disabled={busy} title={e.mode==="allow"?"移出白名单":"提前解封"} target={e.ip+" → "+current}
            description="下次同步时生效，不会恢复旧策略。" confirmLabel="确认移除" onConfirm={()=>update({action:"remove",host:current,ip:e.ip,createdAt:e.createdAt})}>
            {e.mode==="allow"?"移出白名单":"提前解封"}</ConfirmButton>
        </div>)}
      </>}
    </section>
  </div>;
}
