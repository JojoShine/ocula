"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, Boxes, ChevronRight, Plus, RefreshCw, Server, Workflow, X } from "lucide-react";
import type { Business, BusinessRule, Inventory } from "@/lib/business";
import { deploymentHosts, parseEntry, recommend } from "@/lib/business-setup";
import { apiFetch } from "@/lib/ui-types";
import { Checkbox, Input } from "./ui/Input";
import { Pagination } from "./ui/Pagination";
import { BusinessTopology } from "./BusinessTopology";
import { BusinessOperations } from "./BusinessOperations";
import { DataTable } from "./ui/DataTable";
import { Select } from "./ui/Select";
import { ConfirmButton } from "./ui/ConfirmDialog";

const panel = "rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const button = "inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-700 px-3 py-2 text-sm text-white hover:bg-cyan-600 disabled:opacity-50";
const post = (body:object)=>apiFetch<{id:string}>("/api/v1/businesses",{method:"POST",body:JSON.stringify(body)});
const availability = (r:{total?:number;success?:number})=>r.total ? ((r.success??0)*100/r.total).toFixed(2)+"%" : "—";

function State({value}:{value:string}) {
  const color = ["监控正常","正常"].includes(value) ? "text-emerald-700 dark:text-emerald-300 bg-emerald-500/10" :
    ["资源异常","异常","采集失败"].includes(value) ? "text-rose-600 dark:text-rose-300 bg-rose-500/10" : "bg-slate-400/10";
  return <span className={"shrink-0 rounded-full px-2.5 py-1 text-xs "+color}>{value}</span>;
}

function BusinessForm({item,data,done}:{item?:Business;data:Inventory;done:(id:string)=>void}) {
  const {resources,systems,monitorHosts} = data;
  const hosts = deploymentHosts(resources);
  const [deployed,deploy] = useState(()=>item ? item.resources.filter(k=>!k.startsWith("monitor:"))
    : hosts.length===1 ? hosts[0].keys : []);
  const [address,setAddress] = useState(item?.accessUrl??"");
  const [checkUrl,setCheckUrl] = useState("");
  const [customRules,setRules] = useState<BusinessRule[]|undefined>(item?.rules);
  const [customLinks,select] = useState(item?.resources.filter(k=>k.startsWith("monitor:")));
  const entry = parseEntry(address);
  const invalid = !!address.trim() && !entry;
  const rules = customRules ?? (entry ? [entry.rule] : []);
  const links = customLinks ?? recommend(resources,deployed,entry,systems);
  const selected = [...deployed,...links];
  const linked = resources.filter(r=>links.includes(r.key));
  const matching = entry && resources.find(r=>r.type===entry.kind.toUpperCase() && r.host===entry.host && r.port===entry.port && r.path===entry.path);
  const canCreate = entry && !matching && monitorHosts.includes(entry.host);
  const createCheck = !!canCreate && entry?.url===checkUrl;
  const webChecks = linked.filter(r=>r.type.startsWith("HTTP")&&!r.paused).map(r=>r.name);
  if (createCheck) webChecks.push("保存后开始检查业务入口");
  const [environment,setEnvironment] = useState(item?.environment??"生产");
  const [importance,setImportance] = useState(item?.importance??"一般");
  const [busy,setBusy] = useState(false);
  const [error,warn] = useState("");
  const [query,search] = useState("");
  function update(i:number,changes:BusinessRule) {
    setRules(rules.map((r,j)=>i===j?{...r,...changes}:r));
  }
  async function save(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (invalid || busy) return;
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    setBusy(true);warn("");
    try {
      const result = await post({action:"save",id:item?.id,...fields,environment,importance,rules,resources:selected,
        accessUrl:entry?.url??null,createCheck});
      done(result.id);
    } catch(e) {warn(e instanceof Error?e.message:"保存失败");}
    finally {setBusy(false);}
  }
  return <form onSubmit={save} className="space-y-4">
    <section className={panel+" space-y-4"}>
      <h2 className="font-semibold">{item?"编辑业务系统":"新建业务系统"}</h2>
      <div className="grid gap-4 sm:grid-cols-3">
        <label>系统名称<Input required className="mt-1.5 block" name="name" maxLength={100} placeholder="例如 轻问" defaultValue={item?.name}/></label>
        <div>运行环境<Select ariaLabel="运行环境" className="mt-1.5" value={environment} onChange={setEnvironment}
          options={["生产","测试","开发","其他"].map(value=>({value,label:value}))}/></div>
        <label>负责人<Input className="mt-1.5 block" name="owner" placeholder="选填" maxLength={100} defaultValue={item?.owner}/></label>
      </div>
      <fieldset className="min-w-0 space-y-2">
        <legend>部署主机</legend>
        <div className="grid gap-2 lg:grid-cols-2">
          {hosts.map(h=>{
            const checked=h.keys.some(k=>deployed.includes(k));
            return <label key={h.keys[0]} className="flex min-w-0 cursor-pointer items-center gap-3 rounded-lg border border-slate-200 p-3 has-[:checked]:border-cyan-500 has-[:checked]:bg-cyan-500/5 dark:border-slate-700">
              <Checkbox checked={checked} onChange={e=>deploy(e.target.checked?[...deployed,...h.keys]:deployed.filter(k=>!h.keys.includes(k)))}/>
              <Server size={16} className="shrink-0 text-cyan-600"/>
              <span className="min-w-0 flex-1 break-all">{h.name}</span>
              <span className={muted}>{resources.filter(r=>h.keys.includes(r.key)).map(r=>r.type).join(" / ")}</span>
            </label>;
          })}
        </div>
        <p className={muted}>{!hosts.length?"还没有主机，可稍后在设备管理中添加。":hosts.length===1 && !item && deployed.length?"已选中唯一主机。若业务部署在其他机器上，请取消勾选。":"选择实际运行此业务的主机，可多选或暂不关联。"}</p>
      </fieldset>
      <div>
        <label>业务访问地址<Input type="url" className="mt-1.5 block" value={address} maxLength={2048} aria-invalid={invalid}
          autoComplete="off" placeholder="https://example.com/app/" onChange={e=>{setAddress(e.target.value);setCheckUrl("");}}/></label>
        <p className={(invalid?"text-xs text-rose-500":muted)+" mt-1.5"}>{invalid?"请填写完整的 HTTP(S) 地址，不含账号、参数、片段或通配符。":"填业务入口，保留应用目录。没有访问地址可留空，稍后可补充规则。"}</p>
      </div>
    </section>
    <section className={panel+" space-y-3"}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{customRules || customLinks?"当前配置":"自动推荐"}</h3>
        {(customRules || customLinks) && <button type="button" disabled={invalid} className={button}
          onClick={()=>{setRules(undefined);select(undefined);}}>重新自动匹配</button>}
      </div>
      {(customRules || customLinks) && <p className={muted}>保留已有或手动调整的{customRules?"规则":""}{customRules&&customLinks?"和":""}{customLinks?"监控":""}。重新自动匹配将按当前主机与地址替换两项配置，保存后生效。</p>}
      <dl className="grid gap-3 break-all sm:grid-cols-[7rem_1fr]">
        <dt className={muted}>API 归属</dt>
        <dd>{rules.length ? rules.map((r,i)=><div key={i}>{r.host||"任意地址"}{r.port?":"+r.port:""}{r.path||"/"}{r.path?" 及子路径":" 全部路径"}{!r.port?" · 不限端口":""}</div>) : "暂不自动归属 API"}</dd>
        <dt className={muted}>基础监控</dt>
        <dd className="flex flex-wrap gap-2">
          {linked.filter(r=>!r.type.startsWith("HTTP")).map(r=>
            <span key={r.key} title={r.type+" · "+r.name} className="rounded-md bg-slate-100 px-2 py-1 text-xs dark:bg-slate-800">
              {r.type==="TCP"?r.host+":"+r.port+" 端口":r.type==="ICMP"?r.host+" 主机连通性":r.label+"（SNMP）"}{r.paused?"（已暂停）":""}
            </span>)}
          {!linked.some(r=>!r.type.startsWith("HTTP")) && "暂无关联的网络或端口检查"}
        </dd>
        <dt className={muted}>业务可用率</dt>
        <dd className="space-y-2">
          <p>{webChecks.join("，")||"暂无应用检查，保存后可用率显示为 —"}</p>
          {entry && (canCreate ? <label className="flex items-start gap-2">
            <Checkbox checked={checkUrl===entry.url} onChange={e=>setCheckUrl(e.target.checked?entry.url:"")}/>
            <span>创建入口可用性检查<span className={muted+" mt-1 block leading-5"}>每分钟访问一次 {entry.url}。仅勾选可定期读取的页面，响应 200–399 计为成功。</span></span>
          </label> : matching?.paused ? <p className={muted}>入口检查已暂停，可在「服务与 SNMP」恢复。</p>
            : !matching ? <p className={muted}>该主机未获监控授权，仍可保存归属规则。</p>
            : !links.includes(matching.key) && <p className={muted}>已有入口检查，可在高级配置中勾选。</p>)}
        </dd>
      </dl>
      {!customRules && entry && !entry.rule.path && <p className="text-xs text-amber-700 dark:text-amber-300">根地址会匹配该站点的所有路径。多个应用共用域名时，请补充业务目录。</p>}
      <p className={muted}>规则只归属资产库中已发现的接口，不会增加探针采集端口。前端与 API 目录不同时，请在高级配置中调整。</p>
    </section>
    <details className={panel+" space-y-4"}>
      <summary className="cursor-pointer font-semibold">高级配置 <span className={muted+" ml-2 font-normal"}>系统属性、API 规则与监控</span></summary>
      <div className="grid gap-4 sm:grid-cols-2">
        <label>所属单位<Input className="mt-1.5 block" name="unit" maxLength={100} defaultValue={item?.unit}/></label>
        <div>重要程度<Select ariaLabel="重要程度" className="mt-1.5" value={importance} onChange={setImportance}
          options={["核心","重要","一般"].map(value=>({value,label:value}))}/></div>
      </div>
      <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
        <div className="flex items-center justify-between gap-2"><h3 className="font-semibold">API 匹配规则</h3>
          <button className={button} type="button" disabled={rules.length>=50} onClick={()=>setRules([...rules,{}])}><Plus size={15}/>添加规则</button></div>
        <p className={muted+" leading-5"}>每行至少填写一项，同一行全部满足才匹配，多行满足任一行即可。域名或 IP 精确匹配资产地址，端口未记录时只匹配不限端口的规则。路径按完整目录匹配，区分大小写。</p>
        {rules.map((r,i)=><div key={i} className="grid grid-cols-2 items-end gap-2 sm:grid-cols-[2fr_1fr_2fr_auto]">
          <label>域名或 IP<Input className="mt-1.5 block" placeholder="不限" value={r.host??""} onChange={e=>update(i,{host:e.target.value||undefined})}/></label>
          <label>端口<Input type="number" min={1} max={65535} className="mt-1.5 block" placeholder="不限" value={r.port??""} onChange={e=>update(i,{port:e.target.value?Number(e.target.value):undefined})}/></label>
          <label>路径前缀<Input className="mt-1.5 block" placeholder="/app" value={r.path??""} onChange={e=>update(i,{path:e.target.value||undefined})}/></label>
          <button type="button" className={button} onClick={()=>setRules(rules.filter((_,j)=>i!==j))}><X size={14}/>移除规则</button>
        </div>)}
        {!rules.length && <p className={muted}>未添加规则，保存后可手动指定 API。</p>}
      </section>
      <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold">监控项目 · 已选 {links.length}</h3>
          <Input className="sm:w-72" aria-label="搜索资源" placeholder="搜索资源名称或地址" value={query} onChange={e=>search(e.target.value)}/>
        </div>
        <p className={muted}>网络和端口监控可以共享。仅选择能代表本业务的 HTTP(S) 检查，它们将计入业务可用率。</p>
        <div className="grid max-h-72 gap-2 overflow-y-auto lg:grid-cols-2">
          {resources.filter(r=>r.key.startsWith("monitor:") && (r.type+" "+r.name).toLowerCase().includes(query.trim().toLowerCase())).map(r=>
            <label key={r.key} className="flex min-w-0 cursor-pointer items-center gap-2 rounded-lg border border-slate-200 p-3 has-[:checked]:border-cyan-500 dark:border-slate-700">
              <Checkbox checked={links.includes(r.key)} onChange={e=>select(e.target.checked?[...links,r.key]:links.filter(k=>k!==r.key))}/>
              <span className="min-w-0 flex-1 break-all">{r.type} · {r.name}</span><State value={r.state}/>
            </label>)}
          {!resources.some(r=>r.key.startsWith("monitor:")) && <p>暂无可关联监控</p>}
        </div>
      </section>
    </details>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    <button disabled={busy || invalid} className={primary}>保存业务系统</button>
  </form>;
}

function Overview({item}:{item:Business}) {
  return <>
    <div className="flex items-center justify-between gap-2">
      <div className="flex min-w-0 items-center gap-2"><Boxes className="shrink-0 text-cyan-600" size={18}/><strong className="break-all text-base">{item.name}</strong></div>
      <State value={item.state}/>
    </div>
    <div className={muted+" break-words"}>{item.environment} · {item.importance} · {item.unit||"未填单位"} · 负责人 {item.owner||"未指定"}</div>
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      {[["24h 可用率",availability(item)],["已发现 API",item.apis],["待处置风险",item.risks],["资源告警",item.alerts]].map(([key,n])=>
        <div key={key}><div className={muted}>{key}</div><strong className={"text-lg "+(typeof n==="number"&&n&&key!=="已发现 API"?"text-amber-600 dark:text-amber-400":"")}>{n}</strong></div>)}
    </div>
  </>;
}

function Assignment({row,systems,reload}:{row:Inventory["rows"][number];systems:Business[];reload:()=>void}) {
  const [choice,choose] = useState(row.reason==="手动指定"?row.assigned??"":"");
  const [busy,setBusy] = useState(false);
  const [error,warn] = useState(false);
  async function save() {
    setBusy(true);warn(false);
    try {await post({action:"assign",endpointId:row.id,businessId:choice||null});reload();}
    catch {warn(true);}
    finally {setBusy(false);}
  }
  return <div className="flex flex-wrap items-center justify-end gap-2">
    <Select size="sm" className="w-32" ariaLabel={"指定归属 "+row.method+" "+row.normalizedPath} value={choice} onChange={choose}
      options={[{value:"",label:"按规则匹配"},...systems.map(b=>({value:b.id,label:b.name}))]}/>
    <button className={button} disabled={busy||choice===(row.reason==="手动指定"?row.assigned:"")} onClick={()=>void save()}>应用</button>
    {error&&<span role="alert" className="text-rose-500">操作失败，请刷新</span>}
  </div>;
}

type BusinessProps = {
  topology:boolean; switchView:(tab:"businesses"|"topology")=>void; initialScope?:string;
  onIncidents:(scope:{id:string;name:string})=>void; onResource:(scope:string,key:string)=>void;
};
export function BusinessTab({topology,switchView,initialScope="",onIncidents,onResource}:BusinessProps) {
  const [section,select] = useState("关联资源");
  const list = useRef({page:1,scroll:0});
  const restore = useRef(false);
  const [filter,setFilter] = useState("");
  const [scope,setScope] = useState(initialScope);
  const [editing,edit] = useState(false);
  const [query,search] = useState("");
  const [page,turn] = useState(1);
  const [size,resize] = useState(10);
  const [version,refresh] = useState(0);
  const [data,setData] = useState<Inventory>();
  const [loaded,setLoaded] = useState("");
  const [error,warn] = useState("");
  const [saving,busy] = useState(false);
  const reload = ()=>refresh(n=>n+1);
  const overview = !scope;
  const request = topology ? "topology=1" : new URLSearchParams({scope,view:overview&&!editing?"list":"detail",q:query,page:String(page),pageSize:String(size)}).toString();
  const item = data?.systems.find(s=>s.id===scope);
  const groups = data?.systems??[];
  const current = data?.page??1;
  const isSystem = !!scope && !["all","unassigned","conflicts"].includes(scope);
  function open(next:string) {
    const main=document.querySelector("main");
    if (overview && next) list.current={page,scroll:main?.scrollTop??0};
    restore.current=!next;
    if (main) main.scrollTop=0;
    edit(false);setScope(next);turn(next?1:list.current.page);search("");select("关联资源");reload();
  }
  useEffect(()=>{
    const c = new AbortController();
    const load = async ()=>{
      try {
        const d = await apiFetch<Inventory>("/api/v1/businesses?"+request,{signal:c.signal});
        if (!c.signal.aborted) {setData(d);setLoaded(request);warn("");}
      } catch {if (!c.signal.aborted) warn("业务数据读取失败，请刷新。");}
    };
    const start = setTimeout(load,query?220:0);
    const timer = setInterval(load,60000);
    return ()=>{c.abort();clearInterval(timer);clearTimeout(start);};
  },[request,query,version]);
  useEffect(()=>{
    if (overview && loaded===request && restore.current) {
      document.querySelector("main")?.scrollTo(0,list.current.scroll);
      restore.current=false;
    }
  },[overview,loaded,request]);
  async function remove() {
    busy(true);
    try {await post({action:"remove",id:scope});open("");}
    catch {warn("删除失败，请刷新后重试。");}
    finally {busy(false);}
  }
  const pager = <Pagination label={overview?"业务系统分页":"业务接口分页"} page={current} pageSize={size}
    total={data?.total??0} onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>;
  if (!data) return <p>{error||"读取业务系统中…"}</p>;
  if (topology) return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="flex items-center justify-between gap-2">
      <button className={button} onClick={()=>switchView("businesses")}><ArrowLeft size={15}/>返回业务系统</button>
      <button className={button} aria-label="刷新拓扑" onClick={reload}><RefreshCw size={15}/></button>
    </div>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {loaded===request ? <BusinessTopology data={data} filter={groups.some(g=>g.id===filter)?filter:""} change={setFilter}
      inspect={id=>{open(id);switchView("businesses");}}/> : !error && <p>读取拓扑中…</p>}
  </section>;
  return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="flex flex-wrap items-center justify-between gap-3">
      {editing || !overview ? <button className={button} onClick={()=>editing?edit(false):open("")}><ArrowLeft size={15}/>{editing?"取消编辑":"返回业务系统"}</button>
        : <button className={primary} onClick={()=>edit(true)}><Plus size={15}/>新建业务系统</button>}
      {!editing && <div className="flex flex-wrap items-center gap-2">
        {item && <>
          <button className={button} onClick={()=>onIncidents({id:item.id,name:item.name})}>关联事件</button>
          <button className={button} onClick={()=>{setFilter(item.id);switchView("topology");}}><Workflow size={15}/>查看拓扑</button>
        </>}
        {!item && <>
          <button aria-pressed={scope==="all"} className={button} onClick={()=>open("all")}>全部 API {data.count}</button>
          <button aria-pressed={scope==="unassigned"} className={button} onClick={()=>open("unassigned")}>待认领 {data.unassigned}</button>
          <button aria-pressed={scope==="conflicts"} className={button} onClick={()=>open("conflicts")}>规则冲突 {data.conflicts}</button>
        </>}
        <button className={button} aria-label="刷新业务系统" onClick={reload}><RefreshCw size={15}/></button>
      </div>}
    </div>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {(overview || editing) && request!==loaded ? (!error && <p>正在读取业务系统…</p>) : isSystem&&!item ? <p>{loaded===request?"该系统已不存在。":"正在读取业务系统…"}</p> : editing ? <BusinessForm item={item} data={data} done={open}/> :
      overview ? <>
        <p className={muted}>近 24 小时可用率按已启用的 HTTP(S) 成功次数占比计算。资源异常提示关联的主机或服务需要排查，实际业务影响需进一步确认。</p>
        {!groups.length && <div className={panel}>暂无业务系统。新建系统后，可按域名、IP、端口和路径归集 API，关联主机与服务。</div>}
        <div className="grid gap-4 xl:grid-cols-2">{groups.map(g=>
          <button key={g.id} className={panel+" min-w-0 space-y-4 text-left transition hover:border-cyan-500"} onClick={()=>open(g.id)}>
            <Overview item={g}/>
            <div className="flex items-center justify-between border-t border-slate-200 pt-3 dark:border-slate-800">
              <span className={muted}>{g.resources.length} 项关联资源 · {g.rules.length} 条规则</span>
              <span className="inline-flex items-center gap-1 text-cyan-700 dark:text-cyan-300">查看详情<ChevronRight size={15}/></span>
            </div>
          </button>)}</div>
        {pager}
      </> : <>
        {item && <>
          <div className={panel+" space-y-3"}>
            <Overview item={item}/>
            <div className="flex flex-wrap gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
              {["关联资源","已关联 API","变更与调用","系统配置"].map(name=><button key={name} aria-pressed={section===name}
                onClick={()=>select(name)} className="rounded-lg px-3 py-2 text-xs hover:bg-slate-400/10 aria-pressed:bg-cyan-700 aria-pressed:text-white">
                {name}{name==="关联资源"?" · "+item.resources.length:name==="已关联 API"?" · "+item.apis:""}
              </button>)}
            </div>
          </div>
          {section==="系统配置" && <div className={panel+" space-y-3"}>
            <h3 className="font-semibold">访问地址与 API 匹配规则</h3>
            {item.accessUrl && <p className="break-all">业务访问地址 · {item.accessUrl}</p>}
            <div className="flex flex-wrap gap-2">{item.rules.map((r,i)=>
              <code key={i} className="break-all rounded bg-slate-100 px-2 py-1 text-xs dark:bg-slate-800">{r.host||"任意地址"}{r.port?":"+r.port:""}{r.path??"/"}</code>)}</div>
            {!item.rules.length && <p className={muted}>尚未设置匹配规则</p>}
            <div className="flex gap-2">
              <button className={button} onClick={()=>edit(true)}>编辑系统</button>
              <ConfirmButton disabled={saving} title="删除业务系统？" target={item.name}
                description="移除该系统的规则、手动归属、资源关联、变更和相关调用汇总。原有 API、主机、监控和风险记录保留，接口重新按剩余规则匹配。删除后无法撤销。"
                confirmLabel="删除系统" onConfirm={()=>void remove()}>删除</ConfirmButton>
            </div>
          </div>}
          {section==="变更与调用" && <BusinessOperations key={item.id} item={item} data={data}/>}
          {section==="关联资源" && <>
          {!item.resources.length && <p className={muted}>可通过编辑系统关联主机、服务与 SNMP 设备。</p>}
          <div className="grid gap-3 lg:grid-cols-2">{item.resources.map(key=>{
            const r = data.resources.find(r=>r.key===key);
            if (!r) return <div key={key} className={panel}>资源不可用</div>;
            const shared = groups.filter(g=>g.id!==scope && g.resources.includes(key)).map(g=>g.name);
            return <button onClick={()=>onResource(item.id,key)} className={panel+" space-y-2 text-left hover:border-cyan-500"} key={key}>
              <div className="flex items-center justify-between gap-2"><span className="break-all">{r.type} · {r.name}</span><State value={r.state}/></div>
              <div className={muted+" break-words"}>{r.alerts} 条告警{r.total!==undefined&&" · 24h 可用率 "+availability(r)}{shared.length>0&&" · 共享给 "+shared.join("、")}</div>
              <span className="inline-flex items-center gap-1 text-xs text-cyan-700 dark:text-cyan-300">查看监控<ChevronRight size={14}/></span>
            </button>;
          })}</div></>}
        </>}
        {(!item || section==="已关联 API") && <><div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold">{item?"已关联 API":scope==="all"?"全部 API":scope==="conflicts"?"规则冲突":"待认领 API"}</h3>
          <Input className="sm:w-72" aria-label="搜索业务接口" placeholder="搜索域名、方法或路径" value={query} onChange={e=>{search(e.target.value);turn(1);}}/>
        </div>
        <p className={muted}>手动指定优先，其次匹配条件更多的规则，再比较路径长度。不同系统同等匹配时留待认领。选择“按规则匹配”并应用可取消手动指定。</p>
        <DataTable label="业务接口列表" header={<><th>接口</th><th>归属</th><th>累计访问</th><th>风险</th><th className="text-right">调整归属</th></>}>
          {loaded!==request ? <tr><td colSpan={5}>正在读取接口…</td></tr> : !data.rows.length && <tr><td colSpan={5} className="text-center">当前条件下暂无接口</td></tr>}
          {loaded===request && data.rows.map(r=><tr key={r.id}>
            <td className="min-w-48 break-all"><span className="font-mono text-xs">{r.method} {r.normalizedPath}</span>
              <div className={muted}>{r.host}{r.observedPort?":"+r.observedPort:" · 端口未记录"}</div></td>
            <td className="min-w-28 break-all">{groups.find(g=>g.id===r.assigned)?.name??"待认领"}<div className={muted}>{r.reason}</div></td>
            <td>{r.hitCount.toLocaleString()}</td><td>{r.risks}</td>
            <td className="min-w-52"><Assignment key={r.reason+r.assigned} row={r} systems={groups} reload={reload}/></td>
          </tr>)}
        </DataTable>
        {pager}</>}
      </>}
  </section>;
}
