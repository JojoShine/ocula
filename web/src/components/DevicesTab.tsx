"use client";

import { AlertMailSettings } from "./AlertMailSettings";

import { samePageScope } from "@/lib/pagination";
import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, Fingerprint, Plus, RefreshCw } from "lucide-react";
import { Checkbox, Input, Textarea } from "./ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { Select } from "./ui/Select";
import { ConfirmButton } from "@/components/ui/ConfirmDialog";
import { apiFetch, type NavTabId } from "@/lib/ui-types";
import { sealCredential } from "@/lib/device-seal";
import { emptyFilters, hostFilterQuery, HostFilters } from "./HostFilters";
import { HostTagEditor } from "./HostTags";
import { useReadOnly } from "@/lib/read-only";
import { HostInventory } from "./HostInventory";
import { HostSoftwareCard, HostVersionsPanel } from "./HostVersionsPanel";
import type { HostEntry } from "@/lib/host-inventory";
import { HostHistory } from "./HostHistory";
import { HostMetrics, monitoredHosts, type HostPage } from "./HostMetrics";
import type { DeviceRow, DeviceInput } from "@/lib/ssh-device";

const panel = "rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const button = "rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-700 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-600 disabled:opacity-50";
const blank: DeviceInput = {name:"",host:"",port:22,username:"",authType:"password",fingerprint:"",iface:"",disk:""};
const post = (body: unknown) => apiFetch<{fingerprint?:string}>("/api/v1/devices",{method:"POST",body:JSON.stringify(body)});

function DeviceForm({item,pending,publicKey,close}: {pending?:HostEntry; item: DeviceRow | null; publicKey:string|null; close:(saved:boolean)=>void}) {
  const [d,set] = useState<DeviceInput>(()=>item ? {
    name:item.name,host:item.host,port:item.port,username:item.username,authType:item.authType,iface:item.iface,disk:item.disk,fingerprint:"",
  } : pending ? {...blank,host:pending.host,name:pending.name,port:pending.port,username:"ocula",authType:"privateKey"} : blank);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const [editConnection,setEditConnection] = useState(false);
  const renameOnly = item && !editConnection;
  async function submit(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    setBusy(true); setError("");
    try {
      if (renameOnly) {
        await post({action:"rename",id:item.id,name:d.name.trim()});
        close(true);
        return;
      }
      if (!publicKey) throw new Error("请先配置设备加密密钥。");
      if (!d.fingerprint) {
        const response = await post({action:"fingerprint",host:d.host,port:d.port});
        set({...d,fingerprint:response.fingerprint!});
        return;
      }
      if (!crypto.subtle) throw new Error("请通过 HTTPS 打开控制台以加密凭据。");
      const secret = String(new FormData(form).get("secret") ?? "");
      const sealed = await sealCredential(publicKey,d,secret);
      await post({action:"save",id:item?.id,device:d,sealed});
      close(true);
    } catch (e) { setError(e instanceof Error ? e.message : "接入失败"); }
    finally { setBusy(false); }
  }
  return <form onSubmit={submit} className={panel+" space-y-4 text-sm"}>
    <h3 className="font-semibold">{item?"更新 SSH 设备":pending?"配置 SSH 监控":"添加 SSH 设备"}</h3>
    <p className={muted}>{renameOnly
      ? `${item.host}:${item.port} · 仅修改显示名称，无需重新验证 SSH，监控状态保持不变。`
      : "由 Ocula 控制台直接连接 Linux 主机，每 60 秒读取一次系统指标。目标机无需安装探针。"}</p>
    <fieldset disabled={busy} className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
      <label>设备名称<Input required maxLength={100} className="mt-1.5 block" value={d.name} onChange={e=>set({...d,name:e.target.value})}/></label>
      {!renameOnly && <>
        <label>IP 或域名<Input required className="mt-1.5 block" value={d.host} onChange={e=>set({...d,host:e.target.value.trim(),fingerprint:""})}/></label>
        <label>SSH 端口<Input required type="number" min={1} max={65535} className="mt-1.5 block" value={d.port||""} onChange={e=>set({...d,port:Number(e.target.value),fingerprint:""})}/></label>
      </>}
    </fieldset>
    {d.fingerprint && <fieldset disabled={busy} className="space-y-4">
      <div className="rounded-lg bg-cyan-50 p-3 dark:bg-cyan-950/40">
        <p>SSH 主机指纹</p><p className="my-2 break-all font-mono text-xs">{d.fingerprint}</p>
        {item && item.fingerprint!==d.fingerprint && <p className="mb-2 text-amber-500">指纹与原记录不同，请先确认主机身份及密钥变更。</p>}
        <label><Checkbox required /> 已与可信记录核对指纹，并确认有权监控这台设备</label>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <label>SSH 用户名<Input required autoComplete="off" className="mt-1.5 block" value={d.username} onChange={e=>set({...d,username:e.target.value})}/></label>
        <div>认证方式<Select<DeviceInput["authType"]> ariaLabel="认证方式" className="mt-1.5" value={d.authType}
          onChange={authType=>set({...d,authType})} options={[{value:"password",label:"密码"},{value:"privateKey",label:"SSH 私钥"}]}/></div>
        <label>网卡（可选）<Input className="mt-1.5 block" placeholder="默认路由网卡，如 eth0" value={d.iface} onChange={e=>set({...d,iface:e.target.value.trim()})}/></label>
        <label>磁盘（可选）<Input className="mt-1.5 block" placeholder="如 vda，留空不统计磁盘读写" value={d.disk} onChange={e=>set({...d,disk:e.target.value.trim()})}/></label>
      </div>
      {d.authType==="password" ? <label className="block">SSH 密码<Input type="password" name="secret" required maxLength={1024} autoComplete="new-password" className="mt-1.5 block"/></label> :
        <label className="block">SSH 私钥（无口令）<Textarea name="secret" required maxLength={32768} rows={4} autoComplete="off" spellCheck={false} className="mt-1.5 block font-mono" size="sm"/></label>}
      <p className={muted}>建议使用只读账户。凭据在浏览器加密后保存，用于定时采集。更新 SSH 配置需重新填写，验证成功后自动启用监控。</p>
    </fieldset>}
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    <div className="flex flex-wrap gap-3">
      {renameOnly ? <>
        <button disabled={busy||!d.name.trim()||d.name.trim()===item.name} className={primary}>{busy?"保存中…":"保存名称"}</button>
        <button type="button" disabled={busy||!publicKey} className={button} onClick={()=>{setError("");setEditConnection(true);}}>修改 SSH 配置</button>
      </> : <button disabled={busy||!publicKey} className={primary}><Fingerprint size={16}/>{busy?(d.fingerprint?"正在验证并采集，认证最多等待 30 秒…":"正在读取主机指纹…"):d.fingerprint?"测试并保存":"读取主机指纹"}</button>}
      <button type="button" disabled={busy} className={button} onClick={()=>close(false)}>取消</button>
    </div>
  </form>;
}

export interface DeviceView { pending?: HostEntry; fromBusiness?: boolean; fromAlerts?: boolean; id?: string; form?: boolean }

interface DevicesProps {
  view: DeviceView;
  navigate: (tab: NavTabId, view?: DeviceView) => void;
}

export function DevicesTab({ view, navigate }: DevicesProps) {
  const readOnly = useReadOnly();
  const [subView,setSubView]=useState<"overview"|"versions"|"inventory">("overview");
  const [page, setPage] = useState(1);
  const [sizeOverride,setSizeOverride]=useState<number>();
  const [twoRows,setTwoRows]=useState(10);
  const pageSize=sizeOverride??twoRows;
  const [filters,setFilters]=useState(emptyFilters);
  const draftQuery=hostFilterQuery(filters);
  const [applied,setApplied]=useState("");
  useEffect(()=>{
    if (draftQuery===null || draftQuery===applied) return;
    const timer=setTimeout(()=>{setApplied(draftQuery);turnPage(1);},250);
    return ()=>clearTimeout(timer);
  },[draftQuery,applied]);
  useEffect(()=>{
    if (sizeOverride!==undefined) return;
    // Match the sm / md / lg / xl grid columns until a page size is chosen.
    const widths=[640,768,1024,1280].map(w=>window.matchMedia("(min-width: "+w+"px)"));
    const measure=()=>setTwoRows(2*(1+widths.filter(w=>w.matches).length));
    measure();
    widths.forEach(w=>w.addEventListener("change",measure));
    return ()=>widths.forEach(w=>w.removeEventListener("change",measure));
  },[sizeOverride]);
  const [result, setResult] = useState<{query: string; data: HostPage}>();
  const [refresh, change] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const lastCard = useRef<{id: string; scroll: number} | null>(null);
  const { id, form } = view;
  const inList = !id && !form;
  const back = () => window.history.back();
  const query = new URLSearchParams({ view: "hosts", page: String(page), pageSize: String(pageSize),
    ...(id ? {id} : form ? {id: "new"} : {}) }).toString() + (inList && applied ? "&"+applied : "");
  const data = result && (result.query===query || (!error && samePageScope(result.query, query))) ? result.data : undefined;
  const loaded = !!data;

  useLayoutEffect(() => {
    const main = root.current?.closest("main");
    if (!main) return;
    const saved = lastCard.current;
    if (!loaded) return;
    main.scrollTop = inList ? saved?.scroll ?? 0 : 0;
    if (!inList) {
      root.current?.querySelector<HTMLButtonElement>("[data-back]")?.focus({ preventScroll: true });
    } else if (saved) {
      const card = document.getElementById(saved.id);
      card?.scrollIntoView({block:"nearest"});
      card?.focus({ preventScroll: true });
    }
    setError("");
  }, [id, form, inList, loaded]);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      const options = { signal: controller.signal, cache: "no-store" } as const;
      try {
        const data = await apiFetch<HostPage>("/api/v1/devices?" + query, options);
        if (controller.signal.aborted) return;
        setResult({query, data});
        setError("");
      } catch {
        if (!controller.signal.aborted) setError("设备列表更新失败，请刷新。");
      }
    }
    void load();
    const timer = setInterval(load, 30000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [refresh, query]);

  async function action(d:DeviceRow, action:"remove"|"pause"|"resume") {
    setBusy(true); setError("");
    try {
      await post({id:d.id,action});
      if (action==="remove" && window.history.state?.oculaDeviceView?.device?.id === id) back();
      change(n=>n+1);
    } catch(e) {setError(e instanceof Error?e.message:"操作失败");}
    finally {setBusy(false);}
  }

  const hosts = data ? monitoredHosts(data) : [];
  const current = result?.query===query ? result.data.pagination.page : page;
  function turnPage(next: number) {
    setPage(next);
    lastCard.current = null;
    root.current?.closest("main")?.scrollTo(0,0);
  }
  const selected = hosts.find(h => h.id === id);
  const ssh = selected?.device;
  const sshCount = data?.sshCount ?? 0;
  function open(next: DeviceView, trigger: string) {
    if (inList) lastCard.current = {id: trigger, scroll: root.current?.closest("main")?.scrollTop ?? 0};
    navigate("devices", next);
  }

  return <div ref={root} className="space-y-4 tabular-nums">
    <div className="sticky -top-5 z-10 flex flex-wrap items-center justify-between gap-3 bg-slate-50 py-2 dark:bg-slate-950">
      {inList ? <span className="flex flex-wrap items-center gap-2 text-sm">
        <button className={subView==="overview"?primary:button} aria-pressed={subView==="overview"} onClick={()=>setSubView("overview")}>监控概览</button>
        <button className={subView==="versions"?primary:button} aria-pressed={subView==="versions"} onClick={()=>setSubView("versions")}>
          <span>版本与固件风险</span>
          {!!data?.riskHostCount && <span className={"ml-1.5 rounded-full px-1.5 py-0.5 text-xs font-semibold tabular-nums "+(subView==="versions"?"bg-white/20 text-white":"bg-amber-500/15 text-amber-700 dark:text-amber-300")}>{data.riskHostCount}</span>}
        </button>
        <button className={subView==="inventory"?primary:button} aria-pressed={subView==="inventory"} onClick={()=>setSubView("inventory")}>主机台账 / Excel 导入</button>
        {subView==="overview" && <>
        <span>SSH 接入 <b>{data ? sshCount : "—"}</b></span>
        <span>探针接入 <b>{data ? data.pagination.total - sshCount : "—"}</b></span></>}
      </span> : <button type="button" data-back className={button+" inline-flex items-center gap-2"} onClick={back}>
        <ArrowLeft size={16}/>{form && id ? "返回设备详情" : view.fromBusiness ? "返回业务详情" : view.fromAlerts ? "返回告警明细" : "返回设备列表"}
      </button>}
      {!form && <div className="flex flex-wrap items-center gap-2">
        <button aria-label="刷新设备" className={button} onClick={()=>change(n=>n+1)}><RefreshCw size={16}/></button>
        {(inList || selected && !ssh) && <button className={button} onClick={()=>navigate("agents")}>{readOnly?"查看探针":"管理探针"}</button>}
        {!readOnly && inList && <AlertMailSettings className={button}/>}
        {!readOnly && inList && <button id="new-device" className={primary} disabled={!data?.publicKey} onClick={()=>open({form:true},"new-device")}><Plus size={16}/>添加设备</button>}
        {!readOnly && ssh && <>
          <button className={button} disabled={busy} onClick={()=>void action(ssh,ssh.paused?"resume":"pause")}>{ssh.paused?"恢复":"暂停"}</button>
          <button className={button} disabled={busy} onClick={()=>open({id,form:true},"")}>编辑</button>
          <ConfirmButton key={ssh.id} disabled={busy} title="移除 SSH 监控？" target={ssh.name+" · "+ssh.host+":"+ssh.port}
            description="将停止定时采集，并删除 Ocula 保存的登录凭据、主机快照、历史采样和主机告警。目标主机上的账号、密钥和服务保持不变。"
            confirmLabel="移除监控" onConfirm={()=>void action(ssh,"remove")}>移除</ConfirmButton>
        </>}
      </div>}
    </div>
    {inList && subView==="overview" && <HostFilters value={filters} options={result?.data.availableTags??[]}
      systems={result?.data.availableSystems??[]} onChange={setFilters} invalid={draftQuery===null}/>}
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {!readOnly && data && !data.publicKey && <p className="text-amber-500">请先为控制台配置设备加密密钥 OCULA_DEVICE_KEY_FILE。</p>}
    {!data ? !error && <p className={panel}>正在读取设备…</p> :
      id && !selected ? <p className={panel}>找不到这台设备，请返回列表查看其他设备。</p> :
      form ? (!readOnly && (ssh || data.publicKey) ? <DeviceForm key={ssh?.id ?? "new"} pending={view.pending} item={ssh ?? null} publicKey={data.publicKey} close={saved=>{
        if (saved) change(n=>n+1);
        if (window.history.state?.oculaDeviceView?.device?.form) back();
      }}/> : <p className={panel}>当前为只读账号，不支持新增或编辑设备。</p>) :
      selected ? <div key={selected.id} className="space-y-4">
        {ssh && <div className={muted+" space-y-2 break-all"}>
          <p>{ssh.username}@{ssh.host} · 端口 {ssh.port} · {ssh.authType==="password"?"密码":"密钥"} · 每 60 秒采集</p>
          {ssh.lastError && <p className="text-amber-500">{ssh.lastError}</p>}
        </div>}
        {!readOnly && <HostTagEditor id={selected.id} tags={selected.tags} options={data.availableTags} saved={()=>change(n=>n+1)}/>}
        <HostMetrics item={selected}/>
        <HostSoftwareCard hostId={selected.id} sshId={ssh?.id} canAudit={ssh ? !ssh.paused : false} summary={selected.advisory} audit={selected.softwareAudit} onAudited={()=>change(n=>n+1)}/>
        <HostHistory id={selected.id} received={selected.received}/>
      </div> :
      subView==="versions" ? <HostVersionsPanel refresh={refresh} onSelectHost={id=>open({id},"")} onAudited={()=>change(n=>n+1)}/> :
      subView==="inventory" ? <HostInventory refresh={refresh} canConnect={!readOnly && !!data.publicKey}
        connect={pending=>{ if (!readOnly) open({form:true,pending},""); }} detail={id=>open({id},"")}/> :
      !hosts.length ? <p className={panel}>{applied?"没有符合筛选条件的主机。":"暂无设备。可添加 SSH 设备，或在 Linux 探针启用主机采集。"}</p> :
      <>
        <div aria-busy={result?.query!==query} className="grid grid-cols-1 gap-4 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
          {result?.query!==query ? <p role="status" className={muted}>正在加载…</p> :
            hosts.map(item=><HostMetrics key={item.id} item={item} onSelect={()=>open({id:item.id},item.id)}/>)}
        </div>
        <Pagination label="设备分页" page={current} pageSize={pageSize} pageSizeOptions={[twoRows,10,15,20,50]} total={data.pagination.total}
          onPageChange={turnPage} onPageSizeChange={size=>{setSizeOverride(size===twoRows?undefined:size);turnPage(1);}}/>
      </>}
  </div>;
}
