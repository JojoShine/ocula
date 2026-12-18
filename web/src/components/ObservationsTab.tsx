"use client";

import { useEffect,useState } from "react";
import { Labels,MarkButton,MarkRules } from "./TrafficMarks";
import type { MarkSpec } from "@/lib/traffic-marks";
import { RefreshCw,Search } from "lucide-react";
import { categories,clients,isInternal,riskNames,trafficNames } from "@/lib/traffic-class";
import { apiFetch,formatDateTime as stamp,formatTraffic as bytes } from "@/lib/ui-types";
import { SessionSetupHint } from "./SessionSetupHint";
import { Pagination } from "./ui/Pagination";
import { Select } from "./ui/Select";
import { Input } from "./ui/Input";

const views={traffic:"流量分类",egress:"异常外联",reading:"敏感数据行为",profiles:"主体画像",peers:"外联记录",allows:"外联白名单",suggest:"待标记",links:"通信拓扑",quality:"关联质量",marks:"标记规则"};
type View=keyof typeof views;
const help:Record<View,string>={
  marks:"同一节点内，优先匹配单条会话、指定来源与接口、服务或接口，再匹配进程、域名、地址和前缀。同级以最近修改为准。停用或到期后恢复其他匹配及原分类。",
  quality:"最近 15 分钟 · 统计原始会话明细，不计推测。域名候选仅参考同节点近 3 分钟内的唯一解析，进程提示要求同一条持续 TCP 连接。可在网络流量的会话明细查看。",
  links:"近 24 小时 · 按节点、目标 IP、协议和端口汇总主动通信。按发出量排序。历史基线取近 7 天同类时段的 5 分钟有效窗口，排除当天和已知异常时段。",
  suggest:"近 24 小时 · 按来源、客户端和路径首段归纳未标记的未知访问。建议需要人工确认，未记录分类特征的旧请求单独统计。",
  traffic:"近 24 小时 · 按节点、来源、接口和客户端归类。客户端标记、路径和周期只能推测用途。人工纠正影响同类请求和后续统计，安全规则继续运行。",
  egress:"近 7 天 · 每分钟分析。首次出现按节点、对端、协议和端口判断。新节点学习初期常见，先核对是否为正常依赖。UDP 仅按首包推测。",
  reading:"近 30 天 · 核对跨接口、持续低频、夜间及偏离历史习惯的读取。默认待核实，按节点和凭据指纹分析，不按 IP 合并身份。",
  profiles:"近 2 小时有读取或下载的凭据指纹。历史参考取此前 7 天同类时段的活跃半小时中位数，至少 3 天、6 个有效窗口。不同高敏值不能换算为人数。",
  peers:"近 7 天 · 每个窗口汇总本机主动连接或推测发出的 UDP。DNS 为解析关联，无法证明实际访问了该域名。完整的双向明细在「网络流量」。",
  allows:"仅对指定节点、对端 IP、协议和端口暂停新外联提醒。到期自动恢复，原始会话与历史记录仍按保留期限保存。",
};
const states:Record<string,string>={open:"待核实",observed:"仅观察",confirmed:"已确认",dismissed:"已排除",allowed:"已加白"};
const confidence:Record<string,string>={high:"高",medium:"中",low:"低"};
const badge="inline-flex rounded-md bg-cyan-50 px-2 py-1 text-xs font-medium text-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-200";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const panel="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const button="rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-600 disabled:opacity-40 dark:border-slate-700";
type Row={mark?:MarkSpec;tags?:string[];ip?:string|null;sourceBasis?:string;port:number;incidentId?:string;
  recent:number;base?:{days:number;windows:number;median:number};deviation?:boolean;
  prefix:string;category:string;apiCount:number;n:number;proc:number;dns:number;short:number;windows:number;enabled:boolean;
  flowDNS:boolean;flowProcess:boolean;outgoing:number;omitted:number;skipped:number;
  agentId:string;id:string;endpointId:string;clientType:string;trafficClass:string;classReason:string;classConfidence:string;
  method:string;host:string;normalizedPath:string;observedPort:number;requests:number;latest:string;manual?:string;note?:string;
  actor:string;at:string;businesses:string[];apis:string[];count:number;total:number;downloads:number;bytes:number;
  baseline:{days:number;windows:number;median:number}|null;codes:string[];status:string;subject:string;firstAt:string;lastAt:string;
  evidence:{reason:string;details:string[];confidence:string;related:string[]};remote:string;internal:boolean;tx:number;rx:number;localPort:number;
  protocol:string;process:string|null;domain:string|null;groups:number;until:string;reason:string};
type Data={businesses?:{id:string;name:string}[];agents:{id:string;name:string}[];rows:Row[];total:number;summary:{category:string;requests:number;legacy:number;manual:number}[]};
const choices=categories.map(value=>({value,label:trafficNames[value]}));

function Review({r,view,refresh}:{r:Row;view:View;refresh:()=>void}){
  const [editing,setEditing]=useState(false);
  const [choice,setChoice]=useState<string>(view==="traffic"?r.trafficClass:"dismissed");
  const [note,setNote]=useState("");
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  async function save(){
    setBusy(true);setError("");
    const action=view==="traffic"?{action:"correct",endpointId:r.endpointId,agentId:r.agentId,clientType:r.clientType,category:choice||null}
      :view==="allows"?{action:"revoke",agentId:r.agentId,subject:r.subject}
      :{action:"review",id:r.id,...(choice==="7"||choice==="30"?{status:"allowed",days:Number(choice)}:{status:choice})};
    try{
      await apiFetch("/api/v1/observations",{method:"PATCH",body:JSON.stringify({...action,note:note.trim()})});
      setEditing(false);refresh();
    }catch(e){setError(e instanceof Error?e.message:"保存失败");}
    finally{setBusy(false);}
  }
  if(!editing)return <button className={button} onClick={()=>setEditing(true)}>{view==="traffic"?"纠正同客户端全部来源":view==="allows"?"撤销加白":"研判处置"}</button>;
  return <div className="flex flex-wrap items-center gap-2">
    {view==="traffic"&&<p className={muted+" w-full"}>此操作影响本节点同接口、同客户端类型的全部来源。只处理一处来源请使用「标记」。</p>}
    {view!=="allows" && <Select className="w-44" ariaLabel="选择处置" value={choice} onChange={setChoice} options={view==="traffic"?
      [...choices,...(r.manual?[{label:"恢复自动识别",value:""}]:[])]:[{value:"dismissed",label:"排除误报"},{value:"confirmed",label:"确认风险"},
        ...(view==="egress"?[{value:"7",label:"加白 7 天"},{value:"30",label:"加白 30 天"}]:[])]}/>}
    <Input containerClassName="min-w-40 flex-1" aria-label="原因" placeholder="填写核实依据或原因" maxLength={240} value={note} onChange={e=>setNote(e.target.value)}/>
    <button className={button} disabled={busy||!note.trim()} onClick={save}>确认保存</button>
    <button className={button} disabled={busy} onClick={()=>setEditing(false)}>取消</button>
    {error && <p role="alert" className="text-rose-500">{error}</p>}
  </div>;
}

export default function ObservationsTab({onConfigure}:{onConfigure:(id:string)=>void}){
  const [view,choose]=useState<View>("traffic");
  const [agent,node]=useState("");
  const [category,filter]=useState("");
  const [status,state]=useState("");
  const [page,turn]=useState(1);
  const [q,search]=useState("");
  const [revision,setRevision]=useState(0);
  const [data,set]=useState<Data>();
  const [agents,setAgents]=useState<Data["agents"]>([]);
  const [error,fail]=useState("");
  const risk=view==="reading"||view==="egress";
  function open(v:View,query=""){set(undefined);choose(v);filter("");state(v==="egress"?"open":"");turn(1);search(query);}
  function refresh(){setRevision(x=>x+1);}
  const params=new URLSearchParams({agent,view,page:String(page),q,...(category?{category}:{}),...(status?{status}:{})}).toString();
  useEffect(()=>{
    const c=new AbortController();
    set(undefined);fail("");
    if(view==="marks")return;
    const timer=setTimeout(()=>{
      apiFetch<Data>("/api/v1/observations?"+params,{signal:c.signal})
        .then(result=>{if(!c.signal.aborted){setAgents(result.agents);set(result);}})
        .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"读取失败");});
    },150);
    return ()=>{clearTimeout(timer);c.abort();};
  },[params,revision,view]);
  const total=data?.summary.reduce((a,b)=>a+b.requests,0)??0;
  const count=(f:(r:Data["summary"][number])=>number)=>data?.summary.reduce((a,r)=>a+f(r),0)??0;
  const eligible=total-count(r=>r.legacy);
  const unknown=count(r=>r.category==="unknown"?r.requests-r.legacy:0);
  const rate=(n:number,d:number)=>d?Math.round(100*n/d)+"%":"—";
  return <section className="space-y-4 text-sm">
    <div className={panel+" space-y-4 p-4"}>
      <div className="flex flex-wrap gap-2">{(Object.keys(views) as View[]).map(v=>
        <button key={v} aria-pressed={view===v} className={"rounded-lg px-3 py-2 font-medium "+(view===v?"bg-cyan-700 text-white":"hover:bg-slate-400/10")} onClick={()=>open(v)}>{views[v]}</button>)}</div>
      <div className="flex flex-wrap items-center gap-3">
        <Select className="w-60" ariaLabel="节点" value={agent} onChange={v=>{node(v);turn(1);}}
          options={[{label:"全部节点",value:""},...agents.map(a=>({value:a.id,label:a.name}))]}/>
        {risk&&<Select ariaLabel="状态" className="w-36" value={status} onChange={v=>{state(v);turn(1);}}
          options={[{value:"",label:"全部状态"},...Object.entries(states).flatMap(([value,label])=>(value==="allowed"||value==="observed")&&view==="reading"?[]:[{value,label}])]}/>}
        {view!=="marks"&&view!=="quality"&&<Input leftIcon={<Search size={16}/>} aria-label="搜索" containerClassName="min-w-44 flex-1" maxLength={96} value={q}
          placeholder={(view==="traffic"||view==="suggest")?"来源、域名或路径":view==="profiles"?"凭据指纹、业务或接口":view==="reading"?"凭据指纹或记录编号":"对端地址或端口"}
          onChange={e=>{search(e.target.value);turn(1);}}/>}
        <button className={button} onClick={refresh} aria-label="刷新"><RefreshCw size={16}/></button>
      </div>
      <p className={muted}>{help[view]}</p>
    </div>
    {view==="marks"&&<MarkRules key={agent} agent={agent} revision={revision} refresh={refresh}/>}
    {view==="traffic"&&data&&<div className={panel+" flex flex-wrap items-center gap-4 p-5"}>
      <div><p className={muted}>用途识别覆盖分</p><strong className="text-2xl text-cyan-700 dark:text-cyan-300">{eligible?Math.round(100*(eligible-unknown)/eligible)+" / 100":"样本不足"}</strong></div>
      <div className="flex-1 space-y-1"><p>已识别 {eligible-unknown} / {eligible}　未知 {rate(unknown,eligible)}　人工标记或纠正 {rate(count(r=>r.manual),eligible)}</p>
        <p className={muted}>按有分类依据的请求计算，分数表示覆盖率，不代表正确率。另有 {total-eligible} 条旧记录未计分。</p></div>
      <button className={button} onClick={()=>open("suggest")}>查看待标记</button>
    </div>}
    {view==="traffic" && data && <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
      {["",...categories].map(c=>{
        const n=c?data.summary.find(s=>s.category===c)?.requests??0:total;
        return <button key={c} aria-pressed={category===c} onClick={()=>{filter(c);turn(1);}}
          className={panel+" space-y-2 p-4 text-left hover:border-cyan-500 "+(category===c?"ring-2 ring-cyan-600":"")}>
          <span className={muted}>{trafficNames[c]??"全部请求"}</span>
          <span className="flex flex-wrap items-baseline justify-between gap-1"><b className="text-xl tabular-nums">{n.toLocaleString()}</b>
            {!!total&&!!c&&<span className={muted}>{(100*n/total).toFixed(1)}%</span>}</span>
        </button>;
      })}
    </div>}
    {view!=="marks"&&<div className={panel+" divide-y divide-slate-200 dark:divide-slate-800"}>
      {!data?.rows.length && <p role="status" className={muted+" p-6"}>{error||(!data?"正在加载…":risk?"暂无匹配线索。采集缺口和样本不足可能影响判断。":"暂无匹配记录")}</p>}
      {data?.rows.map((r,i)=><article key={params+(r.id??i)} className="space-y-3 break-words p-4 sm:p-5">
        <div className={"flex flex-wrap items-center gap-3 "+muted}>
          <b>{data.agents.find(a=>a.id===r.agentId)?.name}</b>
          <span>{stamp(r.latest??r.lastAt??r.at??r.until)}{view==="allows"?" 到期":""}</span>
          {risk&&<><span className={badge}>{states[r.status]}</span><span>置信度 · {confidence[r.evidence.confidence]}</span></>}
          {r.codes?.map(c=><span key={c} className={badge}>{riskNames[c]}</span>)}
        </div>
        <Labels row={r}/>
        {view==="quality"&&<>
          <SessionSetupHint settings={r} onConfigure={()=>onConfigure(r.agentId)}/>
          {r.enabled && <p>{r.windows?r.windows+" 个窗口 · "+r.n+" 组会话 · 主动发起或推测发出 "+r.outgoing+" 组":"未收到会话窗口"}</p>}
          {r.enabled&&!!r.windows&&<>
            <div className="grid gap-3 sm:grid-cols-2">{[["DNS 域名",r.flowDNS,r.dns,"明文 DNS 应答才有直接依据。直连 IP、缓存或加密 DNS 可能缺失。"],
              ["进程归属",r.flowProcess,r.proc,"受进程可见性与连接寿命限制。窗口内首末包间隔不足一秒的有 "+r.short+" 组。"]] .map(([label,on,n,hint])=>
                <div key={String(label)} className="space-y-2 rounded-lg bg-slate-500/5 p-4"><b>{label} · {on?rate(Number(n),r.n):"未授权"}</b>
                  <p className={muted}>直接关联 {n} / {r.n} 组。{hint}</p></div>)}</div>
            <p className={muted}>仅计总量 {r.omitted} 组 · 超出容量跳过 {r.skipped} 个包</p>
          </>}
        </>}
        {view==="suggest"&&<>
          <p className="break-all font-mono">{r.host}{r.prefix} · {r.ip??"来源未知"} · {clients[r.clientType]}</p>
          <p>{r.n} 次访问 · {r.apiCount} 个接口 · 建议 {trafficNames[r.category]}</p>
          <p className={muted}>{r.reason}</p>
          <MarkButton target={{...r,sourceBasis:r.ip?"peer":"unknown"}} refresh={refresh} label="核对并标记"/>
        </>}
        {view==="links"&&<>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className={badge}>{data.agents.find(a=>a.id===r.agentId)?.name}</span>→
            <span className="rounded-md bg-slate-500/10 px-3 py-2">{r.process??"进程待核实"}</span>→
            <strong className="break-all">{r.domain??r.remote} · {r.protocol}/{r.port} · {r.internal?"内网":"公网"}</strong>→
            <span className={badge}>{data.businesses?.find(b=>b.id===r.mark?.businessId)?.name??"业务待标记"}</span>
          </div>
          <p>{r.groups} 组 · 发出 {bytes(r.tx)} · 收到 {bytes(r.rx)}</p>
          <p className={muted}>最近 5 分钟发出 {bytes(r.recent)} · {r.base&&r.base.days>=3&&r.base.windows>=6?"历史中位数 "+bytes(r.base.median):"基线积累中"} · {r.base?.days??0} / 3 天，{r.base?.windows??0} / 6 个窗口 {r.deviation&&" · 偏离基线"}</p>
          <MarkButton target={r} refresh={refresh}/> <button className={button} onClick={()=>{node(r.agentId);open("peers",r.subject);}}>查看通信记录</button>
        </>}
        {view==="traffic" && <>
          <div className="flex flex-wrap items-center gap-3"><strong>{trafficNames[r.trafficClass]}</strong>
            <span className={badge}>{clients[r.clientType]}</span><span>{r.requests.toLocaleString()} 次</span>
            <span className={muted}>{r.mark?.category?"规则分类":r.manual?"人工纠正":"置信度 · "+confidence[r.classConfidence]}</span>
          </div>
          <p className="break-all font-mono text-xs">{r.method} {r.host}{r.observedPort?":"+r.observedPort:""}{r.normalizedPath}</p>
          <p className={muted}>来源 {r.ip??"未知"} · {r.sourceBasis==="proxy"?"可信代理还原":r.sourceBasis==="peer"?"直连对端":"未核实"}</p>
          <MarkButton target={r} refresh={refresh}/>
          <p className={muted}>{r.note||r.classReason||"历史记录缺少客户端分类依据"}</p>
        </>}
        {risk&&<>
          {r.incidentId?<a className={button} href={"#incident="+r.incidentId}>查看事件</a>:["open","confirmed"].includes(r.status)&&<MarkButton label="转为事件" target={r} incident={{id:r.id,lastAt:r.lastAt}} refresh={refresh}/>}
          <strong className="block break-all font-mono">{r.subject}</strong>
          <p>{r.evidence.reason}</p>
          <p className={muted}>首次观测 {stamp(r.firstAt)} · {r.note||"请核实业务授权和正常调用关系"}</p>
          <details><summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">查看证据</summary>
            {r.evidence.details.map((d,k)=><p className={muted+" mt-2 break-all"} key={k}>{d}</p>)}
          </details>
          {r.evidence.related.map(id=><button key={id} className={button+" mr-2"} onClick={()=>open("reading",id)}>关联读取 · {id.slice(-6)}</button>)}
          <button className={button} onClick={()=>open(view==="reading"?"profiles":"peers",r.subject)}>{view==="reading"?"近两小时画像":"查看外联记录"}</button>
        </>}
        {view==="profiles"&&<>
          <p className="break-all font-mono">{r.actor}</p><p className={muted}>此处按指纹统计。跨会话账号与权限请看 API 资产中的「主体画像与权限」。</p><p>{r.businesses.join("、")}</p>
          <p>近 30 分钟 · {r.count} 个不同高敏值　近 2 小时 · {r.requests} 次读取或下载，{r.total} 个不同高敏值，{r.downloads} 次下载，响应 {bytes(r.bytes)}</p>
          <p className={muted}>{r.baseline? "历史中位数 "+r.baseline.median+" 个 · "+r.baseline.days+" 天 "+r.baseline.windows+" 窗口":"暂无历史样本"}</p>
          {r.apis.map(api=><p className={muted+" break-all font-mono"} key={api}>{api}</p>)}
        </>}
        {view==="peers"&&<>
          <MarkButton target={r} refresh={refresh}/>
          <p><span className={badge}>{r.internal||isInternal(r.remote)?"内网":"公网"}</span>　{r.subject} · {r.protocol==="TCP"?"本机发起":"UDP 推测"} · {r.groups} 组</p>
          <p>发出 {bytes(r.tx)}　收到 {bytes(r.rx)}　DNS {r.domain??"未知"}　进程 {r.process??"未知"}</p>
        </>}
        {view==="allows"&&<p>{r.subject} · {r.reason}</p>}
        {((view==="traffic"&&!!r.classReason)||view==="allows"||(risk&&["open","observed"].includes(r.status))) &&
          <Review r={r} view={view} refresh={refresh}/>}
      </article>)}
      {data && data.total>12 && <Pagination page={page} total={data.total} pageSize={12} onPageChange={turn} className="px-4"/>}
    </div>}
  </section>;
}
