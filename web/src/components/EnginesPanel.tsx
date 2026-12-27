"use client";
import {useEngineStatus} from "./useEngineStatus";
import {IntelPanel} from "./IntelPanel";
import {SuricataMetrics} from "./SuricataMetrics";
import {useEffect,useState,useRef} from "react";
import {Server,ShieldCheck,RefreshCw} from "lucide-react";
import {apiFetch,formatDateTime,formatTraffic} from "@/lib/ui-types";
import {appPath} from "@/lib/app-path";
import {bundle,engines,engineNames,operations,phases,modes,needsPackage,sensorRoutes,routeError,sensorSchema,sensorError,type SensorRoute,type Bundle,type Engine,type EngineEvent,
  type EngineInventory,type EngineRequest,type Inspection,type Operation} from "@/lib/engines";
import {Input,Textarea,Checkbox} from "./ui/Input";
import {Select} from "./ui/Select";
import {ConfirmDialog} from "./ui/ConfirmDialog";

const api="/api/v1/engines";
const panel="space-y-4 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const btn="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-700 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-800 disabled:opacity-50";
const field="grid min-w-0 gap-1.5 text-xs";
const manual={host:"",port:22,username:"root",fingerprint:""};
const describe:Record<Engine,string>={
  crowdsec:"按来源聚合访问日志，检测路径探测和连续认证失败。可能涉及多个接口。",
  sigma:"检查访问记录中的 TRACE / CONNECT 成功响应，以及同一接口单批至少 10 次 502、503、504。",
  crs:"检查过滤后的 HTTP 报文或 HAR，识别注入、跨站脚本、路径穿越等请求特征。只检测，不拦截。",
  zap:"被动检查导入的 HTTP 请求和响应，关注安全响应头、Cookie 属性和信息泄露。不会回放请求。",
  suricata:"用 ET Open 签名检查导入的 PCAP。只分析样本内可见的协议与攻击特征。",
  live:"用 ET Open 签名检查授权网卡和端口的流量副本，仅回传符合范围的告警摘要。",
};
const amount=(n?:number|null)=>n==null?"未上报":n.toLocaleString("zh-CN");
const errorText=(e:unknown)=>e instanceof Error?e.message:"操作未完成";
const options=(obj:Record<string,string>)=>Object.entries(obj).map(([value,label])=>({value,label}));

const emptyRoute={Iface:"",Address:"",Port:80,Host:"",Paths:[] as string[]};
const draftOf=(r:SensorRoute)=>({...r,Paths:r.Paths.join(", ")});
const portCount=(routes:SensorRoute[])=>new Set(routes.map(r=>r.Address+":"+r.Port)).size;

async function stream(input:EngineRequest,onEvent:(e:EngineEvent)=>void){
  const res=await fetch(appPath(api),{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(input)});
  if(!res.ok||!res.body)throw Error((await res.json()).error||"连接失败");
  const reader=res.body.pipeThrough(new TextDecoderStream()).getReader();
  let pending="",completed=false;
  for(;;){
    const part=await reader.read().catch(()=>{throw Error("连接中断，请重新点击「连接并检查环境」核实安装状态再重试");});
    if(part.done)break;
    pending+=part.value;
    const lines=pending.split("\n");
    pending=lines.pop()!;
    for(const line of lines){
      const row:EngineEvent=JSON.parse(line);
      if(row.error)throw Error(row.error);
      if(row.report)completed=true;
      onEvent(row);
    }
  }
  if(!completed)throw Error("连接中断，请先检查目标机状态再重试");
}

export function EnginesPanel({onAlerts,onAgents}:{onAlerts:()=>void;onAgents?:()=>void}){
  const [intel,showIntel]=useState(false);
  const {data,load,refreshError}=useEngineStatus<EngineInventory>(api,30000,!intel);
  const [target,setTarget]=useState(manual);
  const [login,auth]=useState<"password"|"privateKey">("password");
  const [busy,wait]=useState(false),[error,fail]=useState("");
  const [logs,log]=useState<string[]>([]);
  const [result,show]=useState<Inspection>(),[proof,prove]=useState("");
  const [keys,select]=useState<Engine[]>([]);
  const [mode,setMode]=useState<EngineRequest["mode"]>("auto");
  const [dialog,confirm]=useState<Operation>();
  const [hub,configure]=useState({web:"ocula-web",db:"ocula-postgres",port:3200});
  const [draft,edit]=useState([draftOf(emptyRoute)]);
  const [editing,setEditing]=useState(false);
  const [files,upload]=useState<Partial<Record<Bundle,File>>>({});
  const secret=useRef<HTMLInputElement>(null),key=useRef<HTMLTextAreaElement>(null),phrase=useRef<HTMLInputElement>(null);
  const [trusted,trust]=useState(false);
  const events=useRef<HTMLDivElement>(null);
  const initialized=useRef(false);
  useEffect(()=>{
    if(!data||initialized.current)return;
    initialized.current=true;
    const first=data.nodes[0];
    if(first)setTarget(prev=>prev.host?prev:{host:first.host,port:first.port,username:"root",fingerprint:first.fingerprint});
  },[data]);
  useEffect(()=>{if(events.current)events.current.scrollTop=events.current.scrollHeight;},[logs]);
  const same=(v:typeof manual|{host:string;port:number})=>v.host===target.host&&v.port===target.port;
  const known=data?.nodes.filter(same)??[];
  const devices=[...data?.devices??[]];
  for(const n of data?.nodes??[]){
    if(!devices.some(d=>d.host===n.host&&d.port===n.port))devices.push({name:"已纳管",host:n.host,port:n.port,username:"root",fingerprint:n.fingerprint});
  }
  const rows=result?.rows??known.map(n=>n.row);
  const edge=keys.includes("live");
  const packs=[...new Set(keys.map(bundle))];
  const size=packs.reduce((n,k)=>n+(data?.catalog[k]?.size??0),0);
  const current=keys.map(k=>rows.find(r=>r.key===k));
  const managed=keys.every(k=>known.some(n=>n.row.key===k));
  const existing=current.every(r=>r?.installed);
  const canInstall=current.every(r=>r&&!r.installed)&&!keys.some(k=>known.some(n=>n.row.key===k));
  const liveRow=rows.find(r=>r.key==="live");
  const multi=!!data?.catalog.live?.multiPort;
  const editor=edge&&(canInstall||editing&&managed&&existing);
  const routes=draft.map(r=>({...r,Paths:r.Dedicated?["/"]:r.Paths.split(/[\s,，]+/).filter(Boolean)}));
  const live=editor?sensorRoutes.safeParse(routes):null;
  const legacy=canInstall&&edge&&!multi?sensorSchema.safeParse({iface:routes[0].Iface,config:{
    Server:data?.relayHost,Address:routes[0].Address,Host:routes[0].Host,Port:routes[0].Port,Paths:routes[0].Paths}}):null;
  const routeIssue=live&&!live.success?routeError(live.error.issues[0]):legacy&&!legacy.success?sensorError(legacy.error.issues[0]):"";
  const update=(index:number,patch:Partial<typeof draft[number]>)=>edit(prev=>prev.map((r,i)=>i===index?{...r,...patch}:r));
  const unchanged=JSON.stringify(routes.map(draftOf))===JSON.stringify(liveRow?.routes?.map(draftOf));
  const needed=size*7+512*1024**2;
  const blocking=()=>{
    if(!result)return "请先连接并检查环境";
    if(!result.systemd)return "目标机需要 systemd";
    if(!edge&&!result.docker)return "批处理需要控制台宿主机上的 Docker";
    if(edge&&canInstall&&!data?.relayHost)return "实时告警回传需要管理员配置控制台 HTTPS 地址";
    if(edge&&canInstall&&result.conflicts.includes("suricata.service"))return "已有 Suricata 服务，无法重复安装";
    if(routeIssue)return routeIssue;
    for(const k of keys){
      const b=bundle(k),p=data?.catalog[b];
      if(!p?.versions[k])return engineNames[k]+" 不在当前版本清单中";
      if(p.arch!==result.arch)return "当前包适用于 "+p.arch+"，目标机是 "+result.arch;
      if(mode==="offline"){
        if(!files[b])return "请选择 "+b+".tgz";
        if(files[b]?.size!==p.size)return b+".tgz 文件大小与版本清单不符";
      }else if(!p.local&&!p.online)return "此版本未附带 "+b+".tgz，请选择「上传离线包」";
      else if(mode==="online"&&!p.online)return "未配置直连地址，请选择自动中转";
    }
    if(result.free<=needed)return "目标机 /opt 可用空间不足，请预留 "+formatTraffic(needed);
    return "";
  };
  const reason=blocking(),canTransfer=!reason;
  function clear(){
    for(const f of [secret,key,phrase])if(f.current)f.current.value="";
  }
  function change(d:typeof manual){
    setEditing(false);clear(); setTarget(d);show(undefined);prove("");trust(false);select([]);log([]);fail("");upload({});
  }
  async function fingerprint(){
    wait(true);fail("");
    try{
      const {fingerprint}=await apiFetch<{fingerprint:string}>("/api/v1/devices",{method:"POST",body:JSON.stringify({
        action:"fingerprint",host:target.host,port:target.port})});
      change({...target,fingerprint});
    }catch(e){fail(errorText(e));}finally{wait(false);}
  }
  async function execute(action:Operation){
    confirm(undefined);fail("");log([]);wait(true);
    try{
      const credentials=login==="password"?{password:secret.current?.value}:{privateKey:key.current?.value,passphrase:phrase.current?.value||undefined};
      if(!credentials.password&&!credentials.privateKey)throw Error("请填写 SSH 凭据");
      if(needsPackage(action)&&mode==="offline")for(const k of packs){
        log(v=>[...v,"上传并校验 "+k+".tgz"]);
        const file=files[k];
        if(!file)throw Error("缺少离线包");
        const chunk=1024*1024;
        for(let start=0;start<file.size;start+=chunk){
          await apiFetch(api+"/packages/"+k,{method:"PUT",headers:{"content-type":"application/octet-stream",
            "x-ocula-offset":String(start)},body:file.slice(start,start+chunk)});
        }
      }
      const writing=action==="configure"||action==="install"&&edge;
      if(writing&&(!live?.success||routeIssue))throw Error(routeIssue||"请核对采集范围");
      const sensorInput=action==="install"&&legacy?.success?legacy.data:undefined;
      await stream({...target,authType:login,...credentials,mode,action,proof,confirmed:true,
        keys:action==="inspect"?[]:keys,hub,sensor:sensorInput,
        routes:writing&&!sensorInput&&live?.success?live.data:undefined,revision:action==="configure"?liveRow?.revision:undefined},e=>{
        if(e.step)log(v=>[...v,e.message||phases[e.step!]||e.step!]);
        if(e.report&&e.proof){
          show(e.report);prove(e.proof);
          const {web,db,port}=e.report;
          configure({web,db,port});
          if(action==="inspect"||action==="remove"&&edge||writing){
            edit((e.report.rows.find(r=>r.key==="live")?.routes??[emptyRoute]).map(draftOf));
            setEditing(false);
          }
          if(action==="logs")for(const r of e.report.rows.filter(r=>keys.includes(r.key)))
            log(v=>[...v,engineNames[r.key],...r.logs.length?r.logs:["暂无可展示的运行记录"]]);
        }
      });
      await load();
    }catch(e){fail(errorText(e));}finally{wait(false);}
  }
  function card(k:Engine){
    const row=rows.find(r=>r.key===k),node=known.find(n=>n.row.key===k),pkg=data?.catalog[bundle(k)];
    return <label key={k} className={"block min-w-0 space-y-2 rounded-lg border p-4 "+(keys.includes(k)?"border-cyan-500 bg-cyan-50 dark:bg-cyan-950/30":"border-slate-200 dark:border-slate-800")}>
      <div className="flex flex-wrap items-center gap-2">
        <Checkbox aria-label={engineNames[k]} disabled={busy||!result||!trusted} checked={keys.includes(k)}
          onChange={e=>{setEditing(false);select(e.target.checked?k==="live"||edge?[k]:[...keys,k]:keys.filter(x=>x!==k));}}/>
        <strong>{engineNames[k]}</strong>
        <span className={(row?.running?"text-emerald-600 dark:text-emerald-400":"text-slate-500")+" ml-auto text-xs"}>
          {!row?"未检查":!row.installed?"未安装":(row.running?"运行中":"已停止")+(node?" · 已纳管":" · 待纳管")}</span>
      </div>
      <p className={muted}>{describe[k]}</p>
      <p className={muted}>可用版本 {pkg?.versions[k]??"—"} · 包内{ k==="zap"?"被动扫描器":k==="crowdsec"?"场景":"规则"} {amount(pkg?.counts[k])}</p>
      <p className={muted}>运行版本 {row?.version??"—"} · 已加载规则 {row?.installed?amount(row.rules):"—"}</p>
      {row?.installed&&<>
        {k==="live"?<p className={muted}>{row.routes?portCount(row.routes)+" 个端口 · "+new Set(row.routes.map(r=>r.Iface)).size+" 张网卡":"请连接并检查采集范围"}</p>:<p className={muted}>检查快照 {row.at?formatDateTime(new Date(row.at*1000).toISOString()):"等待样本"} · 本批检查 {row.checked??"—"} / 命中 {row.alerts??"—"}</p>}
        <p className={muted}>{k==="live"?"传感器":"共享任务"}内存 {row.memory===null?"—":formatTraffic(row.memory)} · CPU 累计 {row.cpu===null?"—":(row.cpu/1e9).toFixed(1)+" 秒"}</p>
      </>}
    </label>;
  }
  const status=data?.detector;
  const batchKeys=engines.filter(k=>k!=="live").filter(k=>status?.batches?.[k]||data?.nodes.some(n=>n.row.key===k&&n.row.running));
  const now=(data?.serverTime??Date.now())/1000;
  const when=(t?:number)=>t?formatDateTime(new Date(t*1000).toISOString()):"—";
  const stale=!status||now-status.at>300;
  return <div className="space-y-4">
    <nav aria-label="引擎视图" className="flex flex-wrap gap-2">
      {["检测引擎","规则与情报更新"].map((text,i)=><button key={text} className={btn+" aria-pressed:bg-cyan-50 aria-pressed:text-cyan-800 dark:aria-pressed:bg-cyan-950 dark:aria-pressed:text-cyan-300"} disabled={busy} aria-pressed={intel===!!i} onClick={()=>showIntel(!!i)}>
        {text}{i===1&&<span className="hidden font-normal sm:inline">· NVD / OSV / CISA KEV</span>}
      </button>)}
    </nav>
    {intel?<IntelPanel nodes={data?.nodes??[]}/>:<>
    <section className={panel}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="flex items-center gap-2 font-semibold"><Server size={16}/>检测引擎管理</h3>
        <div className="flex flex-wrap gap-2">
          <button className={btn} disabled={busy} onClick={()=>void load()}><RefreshCw size={13}/>刷新统计</button>
          {onAgents&&<button className={btn} onClick={onAgents}>配置过滤报文上报</button>}
          <button className={btn} onClick={onAlerts}>查看第三方告警</button>
        </div>
      </div>
      {refreshError&&<p role="alert" className="text-amber-600">{refreshError}{data?"，当前显示上次统计":""}</p>}
      {data&&batchKeys.length>0&&<div className="space-y-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <strong>本站批处理</strong>
          <span className={muted}>最近回执 {when(status?.at)}</span>
          <span className={muted}>每 30 秒刷新</span>
          {!refreshError&&stale&&<span role="alert" className="text-amber-600">{status?"超过 5 分钟未收到回执，请检查定时任务":"未读取到批处理回执，请检查定时任务"}</span>}
          {!!data.paused&&status?.enabled.length!==0&&<span role="alert" className="text-amber-600">{data.paused} 台 Agent 上报暂停，请复核业务授权</span>}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full whitespace-nowrap text-right text-xs tabular-nums">
            <thead className={muted}><tr>{["引擎","输入状态","最近检测","本批检查 / 命中","累计检查","累计命中","已入库","待研判"].map((h,i)=>
              <th key={h} className={"px-2 py-1 font-normal "+(i<2?"text-left":"")}>{h}</th>)}</tr></thead>
            <tbody>{batchKeys.map(k=>{
              const b=status?.batches?.[k],http=k==="crs"||k==="zap";
              const last=http?status?.[k]?.at:b?.at;
              const warning=refreshError?"上次统计":stale?"状态待核实":!b?"等待统计":b.failed?"本轮处理失败":
                http&&status.expired?"有报文过期":http&&status.queued?"有报文排队":
                k==="suricata"?"离线文件":!last?"等待样本":now-last>600?(http?"近 10 分钟无在线样本":"检测批次延迟"):
                !http&&!b.checked?"本批无访问":"已收到样本";
              return <tr key={k} className="border-t border-slate-200 dark:border-slate-800">
                <th className="px-2 py-2 text-left">{engineNames[k]}{b?.since&&<span className={"block font-normal "+muted}>{when(b.since)} 起</span>}</th>
                <td className={"px-2 text-left "+(warning==="已收到样本"?"text-emerald-600 dark:text-emerald-400":k==="suricata"&&!b?.failed?"":"text-amber-600")}>{warning}</td>
                <td className="px-2">{when(b?.at)}</td>
                <td className="px-2">{amount(b?.checked)} / {amount(b?.alerts)}</td>
                <td className="px-2">{amount(b?.totalChecked)}</td>
                <td className="px-2">{amount(b?.totalHits)}</td>
                <td className="px-2">{amount(data.alerts[k]??0)}</td>
                <td className="px-2">{amount(data.pending[k]??0)}</td>
              </tr>;
            })}</tbody>
          </table>
        </div>
        <p className={muted}>累计检查与命中从引擎名下方的时间起算，含重试。检查按访问或 HTTP 条目计，离线 PCAP 按文件计。入库与待研判按来源统计，含历史导入。无样本时请核对业务流量和上报授权。</p>
      </div>}
      <p className={muted}>批处理引擎安装在控制台宿主机。实时 Suricata 单独安装在获授权的流量节点。检查环境和纳管不会重启服务。CRS 和 ZAP 的在线输入请在对应节点的「采集设置 → 报文上报」中授权。</p>
      <details className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <summary className="cursor-pointer font-medium">各引擎检测范围、规则数与命中情况</summary>
        <div className="mt-3 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {engines.map(k=>{
            const pkg=data?.catalog[bundle(k)], nodes=data?.nodes.filter(n=>n.row.key===k&&n.row.installed)??[];
            const provider=k==="live"?"suricata":k;
            return <section key={k} className="space-y-1 rounded-lg bg-slate-400/5 p-3">
              <h4 className="font-semibold">{engineNames[k]} · {pkg?.versions[k]??"—"}</h4>
              <p className={muted}>{describe[k]}</p>
              <p>包内{k==="zap"?"被动扫描器":k==="crowdsec"?"场景":"规则"} {amount(pkg?.counts[k])} · 最近检查运行中 {nodes.filter(n=>n.row.running).length}/{nodes.length} 台</p>
              <p className={muted}>{provider==="suricata"?"两种模式合计":"本站累计"}命中 {amount(data?data.hitRules[provider]??0:null)} 个规则编号，{amount(data?data.alerts[provider]??0:null)} 条告警</p>
            </section>;
          })}
        </div>
        <p className={muted+" mt-2"}>包内数来自版本清单，ZAP 统计插件声明的被动扫描器。节点以最近一次检查为准，实际覆盖取决于启用状态和输入样本。累计命中含导入及已忽略记录，Suricata 两种模式共用来源，请勿相加。</p>
      </details>
      <fieldset disabled={busy} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div className={field}>目标主机<Select ariaLabel="目标主机" value={devices.some(same)?String(devices.findIndex(same)):""}
            options={[{value:"",label:"手动填写"},...devices.map((d,i)=>({value:String(i),label:d.name+" · "+d.host+":"+d.port}))]}
            onChange={v=>{const d=devices[Number(v)];change(v&&d?{host:d.host,port:d.port,username:d.username,fingerprint:d.fingerprint}:manual);}}/></div>
          <label className={field}>主机地址<Input value={target.host} onChange={e=>{change({...target,host:e.target.value.trim(),fingerprint:""});}}/></label>
          <label className={field}>SSH 端口<Input type="number" min={1} max={65535} value={target.port||""} onChange={e=>{change({...target,port:Number(e.target.value),fingerprint:""});}}/></label>
          <label className={field}>用户名<Input value={target.username} autoComplete="off" onChange={e=>change({...target,username:e.target.value})}/></label>
        </div>
        {!target.fingerprint?<button className={primary} disabled={!target.host||!target.port} onClick={fingerprint}>获取主机指纹</button>:<>
          <label className="flex items-start gap-2 break-all text-xs"><Checkbox checked={trusted} onChange={e=>trust(e.target.checked)}/>
            已核对 SSH 主机指纹　<code>{target.fingerprint}</code></label>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className={field}>认证方式<Select ariaLabel="认证方式" value={login} options={[{value:"password",label:"SSH 密码"},{value:"privateKey",label:"SSH 私钥"}]}
              onChange={v=>{clear();setEditing(false);auth(v);show(undefined);prove("");select([]);}}/></div>
            {login==="password"?<label className={field}>SSH 密码<Input type="password" ref={secret} autoComplete="new-password"/></label>:<>
              <label className={field}>SSH 私钥<Textarea rows={3} ref={key} autoComplete="off"/></label>
              <label className={field}>私钥口令（可选）<Input type="password" ref={phrase} autoComplete="new-password"/></label></>}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button className={primary} disabled={!trusted} onClick={()=>execute("inspect")}><RefreshCw size={14}/>连接并检查环境</button>
            <button className={btn} onClick={()=>{change(manual);}}>清除连接信息</button>
            <span className={muted}>凭据仅供当前页面操作，服务器不保存。需 root 或免交互 sudo。</span>
          </div>
        </>}
      </fieldset>
      {result&&<div className="space-y-2 rounded-lg bg-slate-50 p-3 text-xs leading-6 dark:bg-slate-950">
        <p>{result.os} · {result.arch} · {result.cores} 核 · 可用内存 {formatTraffic(result.ram)} · 磁盘可用 {formatTraffic(result.free)}</p>
        <p>systemd {result.systemd?"可用":"不可用"} · Docker {result.docker?"可用":"不可用"} · 控制台容器 {result.ready?"已识别":"未匹配"} · 网卡 {result.ifaces.join("、")}</p>
        {result.conflicts.length>0&&<p className="text-amber-600">已有同类服务　{result.conflicts.join("、")}，请核实重复采集。</p>}
        {result.errors.length>0&&<p className="text-amber-600">最近任务错误　{result.errors.join("、")}</p>}
      </div>}
    </section>
    <section className={panel}>
      <h3 className="flex items-center gap-2 font-semibold"><ShieldCheck size={16}/>{result?"选择要管理的引擎":known.length?"上次检查 · "+formatDateTime(known[0].checkedAt):"可用引擎"}</h3>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {engines.filter(k=>k!=="suricata").map(card)}
        <details className="min-w-0 self-start rounded-lg border border-slate-200 p-4 dark:border-slate-800">
          <summary className="cursor-pointer text-xs">离线 PCAP 检测 · Suricata　{rows.find(r=>r.key==="suricata")?.running?"运行中":rows.find(r=>r.key==="suricata")?.installed?"已停用":"按需使用"}</summary>
          <div className="mt-3">{card("suricata")}</div>
        </details>
      </div>
      {liveRow?.installed&&!editor&&<SuricataMetrics target={target}/>}
      {liveRow?.routes&&!editor&&<details className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <summary className="cursor-pointer text-sm font-medium">实时采集范围 · {portCount(liveRow.routes)} 个端口{!result?"（上次检查）":""}</summary>
        <div className="mt-2 divide-y divide-slate-200 dark:divide-slate-800">
          {liveRow.routes.map((r,i)=><div key={i} className="grid gap-1 break-all py-2 text-xs sm:grid-cols-[5rem_12rem_1fr_2fr]">
            <span>{r.Iface}</span><code>{r.Address}:{r.Port}</code><span>{r.Host}</span><span>{r.Dedicated?"独占端口 · 全部路径":r.Paths.join("、")}</span>
          </div>)}
        </div>
      </details>}
      <p className={muted}>实时与离线 Suricata 共用告警来源。连接并检查环境后，勾选「Suricata · 实时」可管理采集端口。</p>
      {result&&trusted&&keys.length>0&&<fieldset disabled={busy} className="space-y-4">
        {canInstall&&!edge&&<div className="grid gap-3 sm:grid-cols-3">
          <label className={field}>Web 容器<Input value={hub.web} onChange={e=>configure({...hub,web:e.target.value})}/></label>
          <label className={field}>数据库容器（单容器填同名）<Input value={hub.db} onChange={e=>configure({...hub,db:e.target.value})}/></label>
          <label className={field}>本机 Web 回环端口<Input type="number" value={hub.port} onChange={e=>configure({...hub,port:Number(e.target.value)})}/></label>
        </div>}
        {edge&&existing&&managed&&!editing&&(liveRow?.revision&&liveRow.routes?
          <button className={primary} onClick={()=>{edit(liveRow.routes!.map(draftOf));setEditing(true);}}>编辑采集端口</button>:
          <p className={muted}>请先升级至支持多端口的实时转发器，并重新检查环境。</p>)}
        {editor&&<div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong>实时采集范围 · {draft.length} 条</strong>
            {canInstall&&<span className={muted}>控制台 HTTPS 主机　{data?.relayHost??"未配置"}</span>}
          </div>
          <p className={muted}>填写网卡实际接收的 IPv4、端口和反代改写后的明文 HTTP 路径。相同域名与端口的多个路径用逗号分隔。独占端口将授权该域名下的全部路径。</p>
          {draft.map((r,i)=><div key={i} className="grid gap-2 rounded-lg border border-slate-200 p-3 sm:grid-cols-2 xl:grid-cols-[1fr_1.4fr_1fr_1.6fr_2fr_auto] dark:border-slate-800">
            <div className={field}>采集网卡<Select ariaLabel="采集网卡" disabled={busy} value={r.Iface} options={result.ifaces.map(value=>({value,label:value}))}
              onChange={Iface=>update(i,{Iface,Address:result.ipv4?.[Iface]??""})}/></div>
            <label className={field}>节点业务 IPv4<Input value={r.Address} placeholder="选择网卡后核对" onChange={e=>update(i,{Address:e.target.value.trim()})}/></label>
            <label className={field}>业务 TCP 端口<Input type="number" min={1} max={65535} value={r.Port||""} onChange={e=>update(i,{Port:Number(e.target.value)})}/></label>
            <label className={field}>授权域名<Input value={r.Host} onChange={e=>update(i,{Host:e.target.value.trim()})}/></label>
            <div className={field}>
              <div className="flex flex-wrap justify-between gap-1">授权路径前缀
                {(!canInstall||multi)&&<label className="flex items-center gap-1"><Checkbox checked={!!r.Dedicated}
                  onChange={e=>update(i,{Dedicated:e.target.checked,Paths:r.Paths==="/"?"":r.Paths})}/>独占端口</label>}
              </div>
              <Input aria-label="授权路径前缀" value={r.Dedicated?"/":r.Paths} disabled={r.Dedicated} placeholder="/api, /shop" onChange={e=>update(i,{Paths:e.target.value})}/>
            </div>
            <div className="flex items-end gap-1">
              {(!canInstall||multi)&&<button className={btn} disabled={draft.length>=32}
                onClick={()=>edit([...draft,{...r,Port:0,Paths:"",Dedicated:false}])}>复制</button>}
              <button className={btn} disabled={draft.length===1} onClick={()=>edit(draft.filter((_,j)=>i!==j))}>移除</button>
            </div>
          </div>)}
          <div className="flex flex-wrap gap-2">
            {(!canInstall||multi)&&<button className={btn} disabled={draft.length>=32} onClick={()=>edit([...draft,draftOf(emptyRoute)])}>添加端口</button>}
            {editing&&<>
              <button className={primary} disabled={!!routeIssue||unchanged} onClick={()=>confirm("configure")}>保存并应用</button>
              <button className={btn} onClick={()=>setEditing(false)}>取消编辑</button>
            </>}
          </div>
          {editing&&routeIssue&&<p role="status" className="text-xs text-amber-600 dark:text-amber-400">{routeIssue}</p>}
        </div>}
        {!editing&&(canInstall||managed&&existing)&&<>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className={field}>安装包获取方式<Select ariaLabel="安装包获取方式" value={mode} options={options(modes)} onChange={v=>setMode(v as EngineRequest["mode"])}/></div>
            <p className={muted+" sm:col-span-2 self-end"}>
              {mode==="auto"&&(packs.every(k=>data?.catalog[k]?.online)?
                (canInstall&&!edge?"优先读取本站镜像中的包，缺少时再下载或中转。":"优先通过 HTTPS 下载，连接不可用时自动中转。")
                :"优先使用控制台已有的包，通过 SSH 中转。")}
              {size>0&&<>传输约 {formatTraffic(size)} · 磁盘需预留 {formatTraffic(needed)}。</>}
              {edge?"传感器及转发进程上限合计为单核 45%、1914 MiB。会读取所选端口全部流量副本，仅发送授权告警摘要。":"批处理按顺序执行，每个检测容器上限 1 核、1536 MiB。更新规则会重新校验并应用当前可信包内的规则。"}
            </p>
          </div>
          {packs.map(k=><div key={k} className={muted+" flex flex-wrap items-center gap-3"}>
            {data?.catalog[k]?.local?<a className="text-cyan-700 underline dark:text-cyan-300" href={appPath(api+"/packages/"+k)} download>{k}.tgz</a>:k+".tgz"}
            <span className="break-all">SHA-256　{data?.catalog[k]?.sha256??"无对应版本"}</span>
            {mode==="offline"&&<input aria-label={"上传 "+k} type="file" accept=".tgz" onChange={e=>upload({...files,[k]:e.target.files?.[0]})}/>}
          </div>)}
          {!canTransfer&&<p role="status" className="text-xs text-amber-600 dark:text-amber-400">{reason}</p>}
        </>}
        <div className="flex flex-wrap gap-2">
          {canInstall?<button className={primary} disabled={!canTransfer} onClick={()=>confirm("install")}>安装所选引擎</button>
          :existing&&!managed?<button className={primary} onClick={()=>confirm("adopt")}>纳管已发现的引擎</button>
          :editing?null:existing&&managed?(["verify","start","stop","rules","upgrade","logs","remove"] as const).map(a=>
            <button className={a==="verify"?primary:btn} key={a} disabled={needsPackage(a)&&!canTransfer}
              onClick={()=>a==="logs"||a==="verify"?execute(a):confirm(a)}>{operations[a]}</button>)
          :<p className={muted}>请分别选择已安装与未安装的引擎，或先核实主机上的安装目录。</p>}
        </div>
      </fieldset>}
    </section>
    {(logs.length>0||error||busy)&&<section aria-live="polite" className={panel}>
      <h3 className="font-semibold">{busy?"正在执行…":"操作记录"}</h3>
      <div ref={events} className={muted+" max-h-48 space-y-1 overflow-y-auto break-words font-mono"}>
        {logs.map((line,i)=><p key={i}>{line}</p>)}
      </div>
      {error&&<p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{error}</p>}
    </section>}
    </>}
    {dialog&&<ConfirmDialog title={dialog==="configure"?"应用实时采集范围？":operations[dialog]+"所选引擎？"} target={target.host+" · "+keys.map(k=>engineNames[k]).join("、")}
      description={dialog==="configure"?"将用当前 "+routes.length+" 条配置替换原有范围，短暂重启实时采集和转发服务。未保留的端口将停止采集。独占端口将匹配授权域名的全部路径。":dialog==="adopt"?"仅登记当前安装和状态，保留原服务、规则与凭据。":dialog==="remove"?"移除所选 Ocula 检测组件及其本机凭据，保留历史告警和共享镜像。":"仅在已获授权的主机执行。变更可能暂时中断所选检测，实时采集会读取指定端口上的流量副本。"}
      confirmLabel={operations[dialog]} onConfirm={()=>execute(dialog)} onDismiss={()=>confirm(undefined)}/>}
  </div>;
}
