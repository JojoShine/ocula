"use client";

import { samePageScope } from "@/lib/pagination";
import { useEffect, useState, type FormEvent } from "react";
import { Activity, ArrowLeft, Cable, ChevronRight, Globe, Network, Plus, RefreshCw } from "lucide-react";
import { Input, Textarea } from "./ui/Input";
import { Select } from "./ui/Select";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination, PageViewport } from "./ui/Pagination";
import { DataTable } from "./ui/DataTable";
import { rate } from "./HostMetrics";
import { apiFetch, formatDateTime } from "@/lib/ui-types";
import { useReadOnly } from "@/lib/read-only";
import { enabledMonitorKinds, kinds, monitorBinding, type Monitor, type MonitorConfig, type MonitorInput } from "@/lib/availability";
import { sealBoundCredential } from "@/lib/device-seal";

type Bucket = {bucket:number;total:number;success:number;ms:number|null};
type HostOption = {value:string;label:string;source?:"asset"|"ssh"|"env"};
type Result = {rows:Monitor[];total:number;page:number;publicKey:string|null;hosts:string[];hostOptions?:HostOption[];buckets:Bucket[];since:string};
type ProbeTestResult = {ok:boolean;message:string;ms:number;metrics?:{status?:number;daysLeft?:number}};
const panel = "rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const button = "inline-flex items-center gap-2 rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center gap-2 rounded-lg bg-cyan-700 px-4 py-2 text-white hover:bg-cyan-600 disabled:opacity-50";
const post = (body:object)=>apiFetch<{id:string}>("/api/v1/monitors",{method:"POST",body:JSON.stringify(body)});
const ports = {https:443,http:80,tcp:443,icmp:0,snmp2:161,snmp3:161};
type Kind = keyof typeof kinds;

function parseHeaderLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function AddMonitor({data,done}:{data:Result;done:()=>void}) {
  const hostOptions = data.hostOptions?.length ? data.hostOptions : data.hosts.map(value=>({value,label:value}));
  const [hostSearch,setHostSearch] = useState("");
  const filteredHosts = hostSearch.trim()
    ? hostOptions.filter(o=>o.label.toLowerCase().includes(hostSearch.trim().toLowerCase()) || o.value.includes(hostSearch.trim().toLowerCase()))
    : hostOptions;
  const [host,setHost] = useState(hostOptions[0]?.value??"");
  const [kind,change] = useState<Kind>("https");
  const [method,setMethod] = useState<"GET"|"HEAD"|"POST">("GET");
  const [followRedirect,setFollowRedirect] = useState(false);
  const [error,warn] = useState("");
  const [testResult,setTestResult] = useState<ProbeTestResult | null>(null);
  const [busy,setBusy] = useState(false);
  const [testing,setTesting] = useState(false);
  const snmp = kind.startsWith("snmp");
  const http = kind.startsWith("http");

  function collectPayload(form: HTMLFormElement) {
    const values = new FormData(form);
    const text = (key:string)=>String(values.get(key)??"");
    const monitor:MonitorInput = {kind,name:text("name") || `${host} 健康检查`,host,port:Number(text("port")),path:text("path"),ifIndex:Number(text("ifIndex"))};
    const maxLatencyRaw = text("maxLatencyMs").trim();
    const tlsWarnRaw = text("tlsWarnDays").trim();
    const config: Partial<MonitorConfig> | undefined = http ? {
      method,
      query: text("query").trim(),
      headers: parseHeaderLines(text("headers")),
      body: method==="POST" ? text("body") : "",
      expectStatus: text("expectStatus").trim(),
      expectBody: text("expectBody").trim(),
      jsonPath: text("jsonPath").trim(),
      jsonValue: text("jsonValue").trim(),
      followRedirect,
      ...(maxLatencyRaw ? { maxLatencyMs: Number(maxLatencyRaw) } : {}),
      ...(kind==="https" && tlsWarnRaw ? { tlsWarnDays: Number(tlsWarnRaw) } : {}),
    } : undefined;
    return { monitor, config, values, text };
  }

  async function runTest(form: HTMLFormElement) {
    setTesting(true); warn(""); setTestResult(null);
    const { monitor, config } = collectPayload(form);
    try {
      const res = await apiFetch<{ok:boolean;result:ProbeTestResult}>("/api/v1/monitors",{
        method:"POST",body:JSON.stringify({action:"test",monitor,config}),
      });
      setTestResult(res.result);
    } catch(e) { warn(e instanceof Error ? e.message : "试探失败"); }
    finally { setTesting(false); }
  }

  async function save(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);warn("");
    const { monitor, config, text } = collectPayload(e.currentTarget);
    try {
      const secret = kind==="snmp3" ? JSON.stringify({name:text("user"),authKey:text("authKey"),privKey:text("privKey")}) : text("community");
      const sealed = snmp ? await sealBoundCredential(data.publicKey!,monitorBinding(monitor),secret) : undefined;
      await post({action:"add",monitor,config,sealed});
      done();
    } catch(e) { warn(e instanceof Error?e.message:"保存失败"); }
    finally {setBusy(false);}
  }
  return <form onSubmit={save} className={panel+" space-y-4"}>
    <h3 className="font-semibold">添加服务监控</h3>
    <p className={muted}>可直接选择 Ocula 已纳管的 API 资产或主机设备作为探测目标（也兼容环境变量 OCULA_MONITOR_HOSTS 追加目标）。</p>
    <div className="grid gap-4 sm:grid-cols-2">
      <label>监控名称<Input className="mt-1.5 block" required name="name" maxLength={100} placeholder="例如 网关健康检查 / 登录接口探活"/></label>
      <div>检查方式<Select<Kind> className="mt-1.5" ariaLabel="检查方式" value={kind} onChange={v=>{change(v);setTestResult(null);}}
        options={enabledMonitorKinds.map(value=>({value,label:kinds[value]}))}/></div>
      <div className="space-y-1.5">
        <span>目标资产 / 主机</span>
        {hostOptions.length>10 && <Input size="sm" placeholder="筛选域名、主机名或 IP" value={hostSearch} onChange={e=>setHostSearch(e.target.value)}/>}
        <Select ariaLabel="授权目标" value={host} onChange={v=>{setHost(v);setTestResult(null);}}
          placeholder="暂无可选资产，请先接入 API 或主机" options={filteredHosts.map(o=>({value:o.value,label:o.label}))}/>
      </div>
      {kind!=="icmp" && <label>端口<Input key={kind} className="mt-1.5 block" type="number" name="port" defaultValue={ports[kind]} min={1} max={65535} required/></label>}
      {http && <label>路径<Input className="mt-1.5 block" name="path" defaultValue="/" required maxLength={512} placeholder="/health 或 /api/status"/></label>}
      {http && <div>请求方法<Select<"GET"|"HEAD"|"POST"> className="mt-1.5" ariaLabel="请求方法" value={method} onChange={setMethod}
        options={[{value:"GET",label:"GET"},{value:"HEAD",label:"HEAD"},{value:"POST",label:"POST"}]}/></div>}
      {snmp && <label>接口索引 ifIndex（留空仅查设备）<Input className="mt-1.5 block" name="ifIndex" type="number" min={1} max={2147483647}/></label>}
      {kind==="snmp3" && <>
        <label>只读用户名<Input className="mt-1.5 block" name="user" required maxLength={32}/></label>
        <label>认证口令 · SHA-256<Input className="mt-1.5 block" autoComplete="new-password" name="authKey" type="password" minLength={8} maxLength={128} required/></label>
        <label>加密口令 · AES-128<Input className="mt-1.5 block" autoComplete="new-password" name="privKey" type="password" minLength={8} maxLength={128} required/></label>
      </>}
      {kind==="snmp2" && <label>只读团体字<Input className="mt-1.5 block" autoComplete="new-password" name="community" type="password" maxLength={128} required/></label>}
    </div>
    {http && <div className="space-y-3 rounded-lg bg-slate-50 p-3.5 dark:bg-slate-950/60">
      <div className="text-xs font-medium">深度可用性断言（可选，用于识别返回 200 但业务异常的假活）</div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-xs">Query 参数（不含 ?）<Input className="mt-1 block" name="query" maxLength={512} placeholder="例如 ping=1&source=ocula"/></label>
        <label className="text-xs">预期状态码（默认 200-399）<Input className="mt-1 block" name="expectStatus" maxLength={64} placeholder="例如 200 或 200,204 或 200-299"/></label>
        <label className="text-xs">响应正文必须包含关键字<Input className="mt-1 block" name="expectBody" maxLength={200} placeholder="例如 OK 或 &quot;status&quot;:&quot;UP&quot;"/></label>
        <div className="grid grid-cols-2 gap-2">
          <label className="text-xs">JSON 字段路径<Input className="mt-1 block" name="jsonPath" maxLength={128} placeholder="如 code 或 data.ok"/></label>
          <label className="text-xs">JSON 预期值<Input className="mt-1 block" name="jsonValue" maxLength={128} placeholder="如 0 或 true"/></label>
        </div>
        <label className="text-xs">慢响应告警阈值（ms）<Input className="mt-1 block" name="maxLatencyMs" type="number" min={100} max={30000} placeholder="如 2000（留空不限）"/></label>
        {kind==="https" && <label className="text-xs">TLS 证书到期预警（天）<Input className="mt-1 block" name="tlsWarnDays" type="number" min={1} max={90} defaultValue={15}/></label>}
      </div>
      <label className="flex items-center gap-2 text-xs">
        <input type="checkbox" checked={followRedirect} onChange={e=>setFollowRedirect(e.target.checked)}/>
        跟随重定向（最多 3 跳，仅允许同站或已授权目标）
      </label>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-xs">自定义请求头（每行一条 Key: Value）
          <Textarea className="mt-1 block" rows={2} name="headers" placeholder={"X-Health-Key: demo\nAccept: application/json"}/>
        </label>
        {method==="POST" && <label className="text-xs">POST 请求体（默认 JSON）
          <Textarea className="mt-1 block" rows={2} name="body" placeholder='{"ping":true}'/>
        </label>}
      </div>
    </div>}
    <p className={muted}>每分钟自动探测一次，连续 3 次失败告警，连续 2 次成功恢复；HTTPS 证书剩余天数低于预警值时自动触发证书告警。</p>
    {snmp && !data.publicKey && <p>请先配置设备加密密钥。</p>}
    {testResult && <p role="status" className={"rounded-lg p-3 text-xs "+(testResult.ok?"bg-emerald-500/10 text-emerald-700 dark:text-emerald-300":"bg-rose-500/10 text-rose-700 dark:text-rose-300")}>
      试探{testResult.ok?"通过":"失败"}：{testResult.message} · 耗时 {testResult.ms} ms
      {testResult.metrics?.daysLeft!==undefined && ` · TLS 证书剩余 ${testResult.metrics.daysLeft} 天`}
    </p>}
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    <div className="flex flex-wrap gap-2">
      <button type="button" className={button} disabled={testing || busy || !data.hosts.includes(host)}
        onClick={e=>{const f=e.currentTarget.form; if(f) void runTest(f);}}>
        {testing ? "正在试探…" : "立即试探"}
      </button>
      <button className={primary} disabled={busy || !data.hosts.includes(host) || snmp&&!data.publicKey}>保存并开始监控</button>
    </div>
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
  const cfg = row.config;
  const rulesSummary = row.kind.startsWith("http") && cfg ? [
    cfg.method && cfg.method!=="GET" ? `方法 ${cfg.method}` : null,
    cfg.query ? `?${cfg.query}` : null,
    cfg.expectStatus ? `预期 HTTP ${cfg.expectStatus}` : null,
    cfg.expectBody ? `包含「${cfg.expectBody}」` : null,
    cfg.jsonPath ? `JSON ${cfg.jsonPath}${cfg.jsonValue!==""?"="+cfg.jsonValue:""}` : null,
    cfg.maxLatencyMs ? `耗时 ≤ ${cfg.maxLatencyMs} ms` : null,
    cfg.followRedirect ? "跟随重定向" : null,
    row.kind==="https" && cfg.tlsWarnDays ? `证书预警 ${cfg.tlsWarnDays} 天` : null,
  ].filter(Boolean) : [];
  return <div className="min-w-0 space-y-3">
    {summary}
    {rulesSummary.length>0 && <p className={muted}>探测策略：{rulesSummary.join(" · ")}</p>}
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
  const readOnly = useReadOnly();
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
        !readOnly ? <button className={primary} onClick={()=>add(true)}><Plus size={16}/>添加监控</button> : <span />}
      {!adding && <div className="flex flex-wrap gap-1 text-xs">{[1,24,168,720].map(h=>
        <button key={h} aria-pressed={h===hours} className={"rounded-lg px-2.5 py-2 "+(h===hours?"bg-cyan-700 text-white":"hover:bg-slate-400/10")} onClick={()=>range(h)}>{h<168?h+" 小时":h/24+" 天"}</button>)}
        <button className={button} aria-label="刷新监控" onClick={()=>refresh(v=>v+1)}><RefreshCw size={14}/></button></div>}
    </div>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {!data ? !error && <p>正在读取监控…</p> : adding && !readOnly ? <AddMonitor data={data} done={()=>{add(false);turn(Math.ceil((data.total+1)/size));refresh(v=>v+1);}}/> : id ?
      selected ? <>
        <div className={panel}><MonitorSummary row={selected} range={label}/>
          {!readOnly && <div className="mt-4 flex gap-2">
            <button className={button} disabled={busy} onClick={()=>void action(selected.paused?"resume":"pause")}>{selected.paused?"恢复监控":"暂停监控"}</button>
            <ConfirmButton title="移除监控？" target={selected.name+" · "+selected.host} disabled={busy}
              description="停止定时检查，并删除该监控的凭据、历史采样和告警。此操作无法撤销，不修改目标设备。"
              confirmLabel="移除监控" onConfirm={()=>void action("remove")}>移除</ConfirmButton>
          </div>}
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
