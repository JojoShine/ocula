"use client";

import { samePageScope } from "@/lib/pagination";
import { useEffect, useState, type FormEvent } from "react";
import { Activity, ArrowLeft, Cable, ChevronRight, Globe, Network, Plus, RefreshCw } from "lucide-react";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination, PageViewport } from "./ui/Pagination";
import { DataTable } from "./ui/DataTable";
import { rate } from "./HostMetrics";
import { apiFetch, formatDateTime } from "@/lib/ui-types";
import { enabledMonitorKinds, kinds, monitorBinding, type Monitor, type MonitorInput } from "@/lib/availability";
import { sealBoundCredential } from "@/lib/device-seal";

type Bucket = {bucket:number;total:number;success:number;ms:number|null};
type Result = {rows:Monitor[];total:number;page:number;publicKey:string|null;hosts:string[];buckets:Bucket[];since:string};
const panel = "rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const button = "inline-flex items-center gap-2 rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center gap-2 rounded-lg bg-cyan-700 px-4 py-2 text-white hover:bg-cyan-600 disabled:opacity-50";
const post = (body:object)=>apiFetch<{id:string}>("/api/v1/monitors",{method:"POST",body:JSON.stringify(body)});
const ports = {https:443,http:80,tcp:443,icmp:0,snmp2:161,snmp3:161};
type Kind = keyof typeof kinds;

function AddMonitor({data,done}:{data:Result;done:()=>void}) {
  const [host,setHost] = useState(data.hosts[0]??"");
  const [kind,change] = useState<Kind>("https");
  const [error,warn] = useState("");
  const [busy,setBusy] = useState(false);
  const snmp = kind.startsWith("snmp");
  async function save(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);warn("");
    const values = new FormData(e.currentTarget);
    const text = (key:string)=>String(values.get(key)??"");
    const monitor:MonitorInput = {kind,name:text("name"),host,port:Number(text("port")),path:text("path"),ifIndex:Number(text("ifIndex"))};
    try {
      const secret = kind==="snmp3" ? JSON.stringify({name:text("user"),authKey:text("authKey"),privKey:text("privKey")}) : text("community");
      const sealed = snmp ? await sealBoundCredential(data.publicKey!,monitorBinding(monitor),secret) : undefined;
      await post({action:"add",monitor,sealed});
      done();
    } catch(e) { warn(e instanceof Error?e.message:"保存失败"); }
    finally {setBusy(false);}
  }
  return <form onSubmit={save} className={panel+" space-y-4"}>
    <h3 className="font-semibold">添加监控</h3>
    <div className="grid gap-4 sm:grid-cols-2">
      <label>名称<Input className="mt-1.5 block" required name="name" maxLength={100} placeholder="例如 业务健康检查"/></label>
      <div>检查方式<Select<Kind> className="mt-1.5" ariaLabel="检查方式" value={kind} onChange={change}
        options={enabledMonitorKinds.map(value=>({value,label:kinds[value]}))}/></div>
      <div>授权目标<Select className="mt-1.5" ariaLabel="授权目标" value={host} onChange={setHost}
        placeholder="暂无授权目标" options={data.hosts.map(value=>({value,label:value}))}/></div>
      {kind!=="icmp" && <label>端口<Input key={kind} className="mt-1.5 block" type="number" name="port" defaultValue={ports[kind]} min={1} max={65535} required/></label>}
      {kind.startsWith("http") && <label>只读检查路径<Input className="mt-1.5 block" name="path" defaultValue="/" required maxLength={512}/></label>}
      {snmp && <label>接口索引 ifIndex（留空仅查设备）<Input className="mt-1.5 block" name="ifIndex" type="number" min={1} max={2147483647}/></label>}
      {kind==="snmp3" && <>
        <label>只读用户名<Input className="mt-1.5 block" name="user" required maxLength={32}/></label>
        <label>认证口令 · SHA-256<Input className="mt-1.5 block" autoComplete="new-password" name="authKey" type="password" minLength={8} maxLength={128} required/></label>
        <label>加密口令 · AES-128<Input className="mt-1.5 block" autoComplete="new-password" name="privKey" type="password" minLength={8} maxLength={128} required/></label>
      </>}
      {kind==="snmp2" && <label>只读团体字<Input className="mt-1.5 block" autoComplete="new-password" name="community" type="password" maxLength={128} required/></label>}
    </div>
    <p className={muted}>每分钟检查一次。{kind.startsWith("http")?"仅请求无参数的 GET 路径，200～399 视为成功，不跟随重定向。":kind==="snmp2"?"SNMPv2c 在网络中明文传输，仅用于可信网络，优先使用 SNMPv3。":snmp?"只读取设备状态与指定接口的计数器。":""}</p>
    <p className={muted}>可选目标由控制台环境变量 OCULA_MONITOR_HOSTS 指定，多个域名或 IPv4 地址以逗号分隔。</p>
    {snmp && !data.publicKey && <p>请先配置设备加密密钥。</p>}
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    <button className={primary} disabled={busy || !data.hosts.includes(host) || snmp&&!data.publicKey}>保存并开始监控</button>
  </form>;
}

export function MonitorSummary({row,range,compact=false}:{row:Monitor;range:string;compact?:boolean}) {
  const last = row.checks[0];
  const fresh = last && Date.now()-Date.parse(last.at)<=120000;
  const Icon = row.kind.startsWith("snmp")?Network:row.kind==="tcp"?Cable:row.kind==="icmp"?Activity:Globe;
  const status = row.paused?"已暂停":!last?"待采样":!fresh?"采样过期":last.ok?"正常":"异常";
  const m = last?.metrics;
  const target = kinds[row.kind]+" · "+row.host+(row.port?":"+row.port:"")+row.path+(row.ifIndex?" · ifIndex "+row.ifIndex:"");
  const days = m?.expires ? Math.ceil((Date.parse(m.expires)-Date.now())/86400000) : undefined;
  const rates = compact && row.ifIndex>0 && status==="正常" && (m?.rxBps!==undefined||m?.txBps!==undefined);
  const metrics = [
    [range+"可用率",row.total?(100*row.success/row.total).toFixed(2)+"%":"—"],
    ...(rates ? [["入站",rate(m.rxBps,true)],["出站",rate(m.txBps,true)]]
      : [["平均耗时",row.avgMs===null?"—":row.avgMs+" ms"],["成功 / 总计",row.success+" / "+row.total]]),
  ];
  const summary = <>
    <span className="block space-y-1">
      <span className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2"><Icon size={18} className="shrink-0 text-cyan-600"/>
          <strong className={compact?"truncate text-base":"break-all text-base"} title={row.name}>{row.name}</strong>
        </span>
        <span className={"shrink-0 rounded-full px-2.5 py-1 text-xs "+(status==="正常"?"bg-emerald-500/10 text-emerald-700 dark:text-emerald-300":status==="异常"?"bg-rose-500/10 text-rose-600 dark:text-rose-300":"bg-slate-500/10")}>{status}</span>
      </span>
      <span className={muted+" flex items-center justify-between gap-2"}>
        <span className={compact?"truncate":"break-all"} title={target}>{target}</span>
        {compact && days!==undefined && Number.isFinite(days) && <span className="shrink-0" title={"TLS 证书到期 "+formatDateTime(m.expires)}>
          {days<=0?"证书已过期":"证书剩余 "+days+" 天"}</span>}
      </span>
    </span>
    <span className={compact?"grid grid-cols-[minmax(max-content,1fr)_minmax(0,1fr)_auto] items-start gap-1 min-[360px]:gap-2":"grid grid-cols-3 gap-2"}>
      {metrics.map(([key,val])=><span key={key} className="min-w-0">
        <span className={muted+" block"}>{key}</span>
        <strong className="mt-1 block text-sm min-[360px]:text-base">{val}</strong>
      </span>)}
    </span>
  </>;
  const time = formatDateTime(last?.at);
  const result = last?time+" · "+last.message+" · "+last.ms+" ms":"等待首次检查";
  if (compact) return <>
    {summary}
    <span className="mt-auto flex items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
      <span title={result} className={"truncate "+(status==="异常"?"text-xs text-rose-600 dark:text-rose-300":muted)}>
        {last ? time.slice(fresh?11:5)+" · "+(rates&&m.iface?m.iface:last.message)+" · "+last.ms+" ms" : result}
      </span>
      <span className="inline-flex shrink-0 items-center gap-1 text-cyan-700 dark:text-cyan-300">查看详情<ChevronRight size={15}/></span>
    </span>
  </>;
  return <div className="min-w-0 space-y-3">
    {summary}
    {m?.expires && <p className={muted}>TLS 证书到期 {formatDateTime(m.expires)} · 剩余 {days} 天</p>}
    {m?.uptime!==undefined && <div className={muted+" space-y-1 break-words"}>
      <p>{m.sysName || "SNMP"} · 管理进程运行 {Math.floor(m.uptime/86400)} 天 {Math.floor(m.uptime%86400/3600)} 时 {Math.floor(m.uptime%3600/60)} 分 · {m.interfaces??"—"} 个接口</p>
      {!!row.ifIndex && <>
        <p>{m.iface || "接口"} · {m.state===1?"在线":m.state===2?"离线":"状态 "+(m.state??"未知")} · 入站 {rate(m.rxBps,true)} · 出站 {rate(m.txBps,true)}</p>
        <p>累计接收错误 {m.inErrors??"—"} · 发送错误 {m.outErrors??"—"}</p>
      </>}
    </div>}
    <p className={muted}>{result}</p>
  </div>;
}

function Timeline({data,hours}:{data:Result;hours:number}) {
  const [selected,select] = useState(59);
  const byIndex = new Map(data.buckets.map(b=>[b.bucket,b]));
  const current = byIndex.get(selected);
  const stamp = (i:number)=>formatDateTime(new Date(Date.parse(data.since)+i*hours*60000).toISOString());
  return <div className={panel+" space-y-3"}>
    <h3 className="font-medium">可用性历史</h3>
    <div className={muted}>每格 {hours} 分钟 · 绿色全部成功，橙色部分失败，红色全部失败，灰色无采样</div>
    <div className="flex h-12 gap-px">{Array.from({length:60},(_,i)=>{
      const b = byIndex.get(i);
      return <button key={i} aria-label={stamp(i)} aria-pressed={selected===i} onClick={()=>select(i)} onMouseEnter={()=>select(i)}
        className={"min-w-0 flex-1 rounded-sm "+(!b?"bg-slate-300 dark:bg-slate-700":b.success===b.total?"bg-emerald-500":b.success?"bg-amber-500":"bg-rose-500")+(selected===i?" ring-2 ring-cyan-700 dark:ring-cyan-200":"")}/>;
    })}</div>
    <div className={muted+" flex justify-between"}><span>{stamp(0)}</span><span>{stamp(60)}</span></div>
    <div>{stamp(selected)} 起 · {current?"成功 "+current.success+" / "+current.total+" 次 · 平均耗时 "+(current.ms===null?"—":current.ms+" ms"):"无采样"}</div>
  </div>;
}

export function MonitorsTab({initialId,backToAlerts,fromBusiness}:{initialId:string;fromBusiness?:boolean;backToAlerts:()=>void}) {
  const [id,choose] = useState(initialId);
  const [adding,add] = useState(false);
  const [hours,range] = useState(24);
  const [size,resize] = useState(10);
  const [page,turn] = useState(1);
  const [revision,refresh] = useState(0);
  const [busy,setBusy] = useState(false);
  const [error,warn] = useState("");
  const [state,set] = useState<{query:string;data:Result}>();
  const query = "?page="+page+"&pageSize="+size+"&hours="+hours+"&id="+encodeURIComponent(id);
  const data = state && (state.query===query || (!error && samePageScope(state.query,query))) ? state.data : undefined;
  const selected = id && data?.rows[0];
  const label = hours<168?hours+" 小时":hours/24+" 天";
  useEffect(()=>{
    const c = new AbortController();
    const load = async ()=>{
      try {
        const result = await apiFetch<Result>("/api/v1/monitors"+query,{signal:c.signal});
        if(!c.signal.aborted){set({query,data:result});if(!id)turn(result.page);warn("");}
      } catch {if(!c.signal.aborted) warn("监控数据读取失败，请刷新。");}
    };
    void load();
    const timer = setInterval(load,30000);
    return ()=>{c.abort();clearInterval(timer);};
  },[query,id,revision]);
  function back() {
    if (adding) add(false);
    else if (initialId) backToAlerts();
    else choose("");
  }
  async function action(action:string) {
    setBusy(true);
    try {
      await post({action,id});
      if (action==="remove") back();
      refresh(v=>v+1);
    } catch {warn("操作失败，请刷新后重试。");}
    finally {setBusy(false);}
  }
  return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="flex flex-wrap items-center justify-between gap-3">
      {id||adding ? <button className={button} onClick={back}><ArrowLeft size={15}/>{id&&initialId?fromBusiness?"返回业务详情":"返回告警明细":"返回监控列表"}</button> :
        <button className={primary} onClick={()=>add(true)}><Plus size={16}/>添加监控</button>}
      {!adding && <div className="flex flex-wrap gap-1 text-xs">{[1,24,168,720].map(h=>
        <button key={h} aria-pressed={h===hours} className={"rounded-lg px-2.5 py-2 "+(h===hours?"bg-cyan-700 text-white":"hover:bg-slate-400/10")} onClick={()=>range(h)}>{h<168?h+" 小时":h/24+" 天"}</button>)}
        <button className={button} aria-label="刷新监控" onClick={()=>refresh(v=>v+1)}><RefreshCw size={14}/></button></div>}
    </div>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {!data ? !error && <p>正在读取监控…</p> : adding ? <AddMonitor data={data} done={()=>{add(false);turn(Math.ceil((data.total+1)/size));refresh(v=>v+1);}}/> : id ?
      selected ? <>
        <div className={panel}><MonitorSummary row={selected} range={label}/>
          <div className="mt-4 flex gap-2">
            <button className={button} disabled={busy} onClick={()=>void action(selected.paused?"resume":"pause")}>{selected.paused?"恢复监控":"暂停监控"}</button>
            <ConfirmButton title="移除监控？" target={selected.name+" · "+selected.host} disabled={busy}
              description="停止定时检查，并删除该监控的凭据、历史采样和告警。此操作无法撤销，不修改目标设备。"
              confirmLabel="移除监控" onConfirm={()=>void action("remove")}>移除</ConfirmButton>
          </div>
        </div>
        <Timeline data={data} hours={hours}/>
        <h3 className="font-medium">最近 20 次检查</h3>
        <DataTable label="最近检查" header={<><th>时间</th><th>状态</th><th>耗时</th><th>结果</th>{!!selected.ifIndex&&<><th>入站</th><th>出站</th></>}</>}>
          {selected.checks.map(c=><tr key={c.at}><td>{formatDateTime(c.at)}</td><td className={c.ok?"text-emerald-600":"text-rose-500"}>{c.ok?"成功":"失败"}</td><td>{c.ms} ms</td><td>{c.message}</td>
            {!!selected.ifIndex&&<><td>{rate(c.metrics.rxBps,true)}</td><td>{rate(c.metrics.txBps,true)}</td></>}</tr>)}
        </DataTable>
      </> : <p>监控目标不存在。</p> : <>
        <p className={muted}>每分钟检查一次，按实际采样计算可用率，耗时仅统计成功检查。连续 3 次失败告警，连续 2 次成功恢复。</p>
        {!data.rows.length && <p className={panel}>尚未添加监控。请选择授权目标，添加 HTTP、HTTPS、TCP 或 ICMP 检查。</p>}
        <PageViewport page={data.page} pageSize={size} total={data.total} loading={state?.query!==query}>
          <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,20.5rem),1fr))] gap-4">{data.rows.map(row=>
            <button type="button" key={row.id} className={panel+" flex min-w-0 flex-col gap-3 text-left transition hover:border-cyan-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan-500"} onClick={()=>choose(row.id)}>
              <MonitorSummary row={row} range={label} compact/>
            </button>)}</div>
        </PageViewport>
        <Pagination label="服务监控分页" page={state?.query===query?data.page:page} pageSize={size} total={data.total} onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
      </>}
  </section>;
}
