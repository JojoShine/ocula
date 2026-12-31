"use client";

import { useEffect,useState } from "react";
import { Activity,ChevronRight,RefreshCw,Search } from "lucide-react";
import { apiFetch,formatTraffic } from "@/lib/ui-types";
import { trafficNames } from "@/lib/traffic-class";
import { biasedTraffic,volumeMetric,sparseErrors,blockerHelp,learningProgress,nextStage,metricReady,activeMode,decisions,dimensions,metrics,stages,type Control,type Dimension,type Reference,type Values } from "@/lib/baseline-rules";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";
import { ConfirmDialog } from "./ui/ConfirmDialog";

const url="/api/v1/baselines";
const panel="min-w-0 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const accent="text-cyan-700 dark:text-cyan-300";
const warn="text-amber-700 dark:text-amber-400";
const button="rounded-lg border border-slate-200 px-3 py-2 text-xs hover:border-cyan-600 disabled:opacity-40 dark:border-slate-700";
const states:Record<string,string>={
  waiting:"待采集",learning:"样本学习中",observe:"初期观察",basic:"正常监测",initial:"正常监测",
  stable:"稳定监测",mature:"稳定监测",pending:"偏离待核实",blocked:"含隔离样本",
  frozen:"已暂停学习",watch:"持续观察",confirmed:"已转业务事件",recovered:"已恢复正常",
};
const stateFilterOptions:Record<string,string>={
  "":"全部状态",recent:"近 24 小时偏离",pending:"偏离待核实",stable:"稳定监测",learning:"样本学习中",
  blocked:"含隔离样本",watch:"持续观察",frozen:"已暂停学习",confirmed:"已转业务事件",recovered:"已恢复正常",
};
const actions:Record<string,string>={normal:"确认正常并纳入学习",exclude:"排除此样本",incident:"确认风险并转事件",known:"标记已知业务依赖",
  activity:"临时业务活动",watch:"持续观察，暂停学习",clear:"解除标记或活动",hours:"设置业务时段",freeze:"冻结学习",resume:"恢复学习",rebuild:"重新建立基线"};
const descriptions:Record<string,string>={
  normal:"仅放行当前窗口，后续参考值计算生效。",exclude:"当前窗口将从后续学习中排除。",incident:"该窗口将永久隔离，通知负责业务的处置人员。",
  known:"减少重复的首次外联提示。外发激增和独立规则继续检测。",activity:"从现在起单独学习活动时段，到期恢复普通基线。",
  watch:"指定天数内继续检测，期间样本不自动参与学习。",clear:"恢复普通学习规则，保留过往研判。",
  hours:"按北京时间设置，支持跨午夜。自定义后按同类日期的业务、非工作与夜间时段分别学习。",freeze:"保留当前参考样本，继续检测。冻结期间的窗口不自动回填。",
  resume:"从下一个完整窗口恢复学习。",rebuild:"仅使用此后采集的完整窗口重新学习，保留历史证据和人工处置。"};
const options=(o:Record<string,string>)=>Object.entries(o).map(([value,label])=>({value,label}));
const time=new Intl.DateTimeFormat("zh-CN",{timeZone:"Asia/Shanghai",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",hourCycle:"h23"});
const stamp=(s:string|number)=>time.format(new Date(s));
const num=(n:number)=>n.toLocaleString("zh-CN",{maximumFractionDigits:2});
function display(key:string,n:number){
  const unit=metrics[key]?.[1]??"";
  return unit==="B"||unit==="bps"?formatTraffic(n,unit==="bps"):num(n)+unit;
}
type Named={id:string;name:string};
type Obj={id:string;kind:Dimension;cohort:string;label:string;zone:string;latest:string;businessId:string|null;revision:number;control:Control};
type Row=Obj&{partial?:boolean;pendingCoverage?:Reference["coverage"];recentCount:number;lastPending:string|null;pendingReason:string|null}&Pick<Reference,"eligible"|"elapsed"|"observationOnly">&{state:string;status:string;pending:number;peak:number;node:string;days:number;windows:number;period:string;blockers:string[]};
type List={agents:Named[];rows:Row[];counts:{recent:number;rechecking:number;objects:number;covered:number;stable:number;pending:number;learning:number;blocked:number;total:number;latest:string|null}[]};
type Sample={observed?:NonNullable<Reference["coverage"]>&{requests:number;apis:number;bytes:number};at:string;period:string;decision:string;priority:number;features:string[];values:Values;reference:Reference;reasons:string[];blockers:string[];revision:number;incidentId:string|null};
type Detail={obj:Obj;businesses:Named[];samples:Sample[];total:number;audit:{createdAt:string;actor:string;action:string;detailJson:{note:string;at?:string}}[]};
const err=(e:unknown)=>e instanceof Error?e.message:"加载失败";
const category=(o:Obj)=>trafficNames[o.cohort]??o.zone;


function biased(s:Sample){
  return !s.reference.observationOnly&&biasedTraffic(s.reference.coverage??s.observed);
}
function usable(s:Sample,key:string){
  const b=s.reference.metrics[key];
  return b&&metricReady(b,s.reference,key)&&!(volumeMetric(key)&&biased(s))?b:undefined;
}

function Trend({samples,metric}:{samples:Sample[];metric:string}){
  const rows=[...samples].reverse().filter(s=>s.values[metric]!==undefined);
  if(!rows.length)return null;
  const max=Math.max(1,...rows.flatMap(r=>[r.values[metric],usable(r,metric)?.high??0]));
  return <div className="space-y-2">
    <div className="flex flex-wrap justify-between gap-1 text-xs"><b>{metrics[metric][0]}趋势</b><span className={muted}>本页窗口 · <span className={accent}>实际值</span> / <span className={warn}>参考中位数</span></span></div>
    <div className="flex h-24 items-end gap-2 border-b border-slate-300 dark:border-slate-700">
      {rows.map(r=>{
        const b=usable(r,metric);
        return <div key={r.at} className="relative flex h-full flex-1 items-end justify-center bg-slate-400/5" title={stamp(r.at)+" · "+display(metric,r.values[metric])+(b?" / "+display(metric,b.median):"")}>
          <span className={"w-1/2 max-w-12 rounded-t "+(r.priority?"bg-rose-500":"bg-cyan-600")} style={{height:r.values[metric]*100/max+"%"}}/>
          {b&&<span className="absolute w-full border-t-2 border-amber-500" style={{bottom:b.median*100/max+"%"}}/>}
        </div>;
      })}
    </div>
    <div className={muted+" flex justify-between"}><span>{stamp(rows[0].at)}</span><span>{stamp(rows[rows.length-1].at)}</span></div>
  </div>;
}

function Manage({data,sample,refresh}:{data:Detail;sample:Sample;refresh:()=>void}){
  const {obj}=data,c=obj.control;
  const frozen=!!c.frozen;
  const mode=activeMode(c,Date.now());
  const choices=options(actions).filter(({value:v})=>{
    if(sample.decision==="moved"&&["normal","exclude","incident"].includes(v))return false;
    if(v==="normal")return !frozen&&!(["watch","frozen"].includes(sample.decision))&&!sample.blockers.length&&!sample.incidentId&&sample.decision!=="normal"&&Date.parse(sample.at)>=(c.since??0);
    if(v==="exclude")return !sample.incidentId&&sample.decision!=="excluded";
    if(v==="incident")return !sample.incidentId;
    if(v==="known")return obj.kind==="network"||obj.kind==="process";
    if(v==="clear")return !!mode;
    if(v==="resume")return frozen;
    if(v==="freeze")return !frozen;
    return true;
  });
  const [action,set]=useState("");
  const [note,reason]=useState("");
  const [businessId,bind]=useState(obj.businessId??"");
  const [days,span]=useState("7");
  const [name,title]=useState("");
  const [start,from]=useState(String(c.start??8)),[end,to]=useState(String(c.end??18));
  const [busy,wait]=useState(false),[error,fail]=useState(""),[confirm,ask]=useState(false);
  const scoped=["normal","exclude","incident"].includes(action);
  const timed=action==="watch"||action==="activity";
  async function submit(){
    wait(true);fail("");
    try{
      await apiFetch(url,{method:"PATCH",body:JSON.stringify({id:obj.id,revision:obj.revision,action,note,
        ...(scoped&&{at:sample.at,sampleRevision:sample.revision}),...(action==="incident"&&{businessId}),
        ...(timed&&{days:Number(days)}),...(action==="activity"&&{name}),...(action==="hours"&&{start:Number(start),end:Number(end)})})});
      refresh();
    }catch(e){fail(err(e));}finally{wait(false);}
  }
  const hours=Array.from({length:24},(_,i)=>({value:String(i),label:i+":00"}));
  return <div className="space-y-3 rounded-lg bg-slate-400/5 p-4">
    <div className="flex flex-wrap items-center justify-between gap-2"><b>研判与学习管理</b>
      <span className={muted}>{frozen?"已冻结":"自动学习"} · 业务时段 {c.start??8}:00 – {c.end??18}:00
        {mode&&" · "+(c.name??actions[mode])+(c.until?" 至 "+stamp(c.until):"")}{c.since&&" · 重建于 "+stamp(c.since)}</span></div>
    <Select ariaLabel="基线操作" value={action} onChange={set} options={choices} placeholder="选择样本处置或学习设置"/>
    {action&&<>
      <p className={muted}>{scoped?"仅 "+stamp(sample.at)+" 窗口":"仅此节点、对象和分类"} · {descriptions[action]}
        {!scoped&&mode&&["activity","watch","known"].includes(action)&&" 将替换原有标记或活动。"}</p>
      {action==="incident"&&<Select ariaLabel="负责业务" value={businessId} onChange={bind} disabled={!!obj.businessId}
        options={data.businesses.map(b=>({value:b.id,label:b.name}))} placeholder="选择负责业务"/>}
      {action==="activity"&&<Input aria-label="活动名称" placeholder="例如 入学报名" value={name} maxLength={40} onChange={e=>title(e.target.value)}/>}
      {timed&&<Select ariaLabel="有效天数" value={days} onChange={span} options={[1,3,7,14,30,60,90].map(d=>({value:String(d),label:d+" 天"}))}/>}
      {action==="hours"&&<div className="grid grid-cols-2 gap-2"><Select ariaLabel="业务开始" value={start} onChange={from} options={hours}/><Select ariaLabel="业务结束" value={end} onChange={to} options={hours}/></div>}
      <Input aria-label="研判依据" maxLength={240} value={note} placeholder="填写研判依据或变更原因" onChange={e=>reason(e.target.value)}/>
      <div className="flex gap-2"><button className="rounded-lg bg-cyan-700 px-4 py-2 text-xs text-white disabled:opacity-40"
        disabled={busy||!note.trim()||(action==="incident"&&!businessId)||(action==="activity"&&!name.trim())||(action==="hours"&&start===end)}
        onClick={()=>["rebuild","incident"].includes(action)?ask(true):void submit()}>保存操作</button>
        <button className={button} onClick={()=>set("")}>取消</button></div>
      {error&&<p className={warn} role="alert">{error}</p>}
    </>}
    {confirm&&<ConfirmDialog title={actions[action]} target={obj.label} description={descriptions[action]} confirmLabel="确认执行" onDismiss={()=>ask(false)} onConfirm={()=>void submit()}/>}
  </div>;
}

function Inspector({row,refresh,recent}:{row:Row;recent:boolean;refresh:()=>void}){
  const [pending,only]=useState(row.pending>0),[page,turn]=useState(1),[index,select]=useState(0);
  const [data,show,paging]=usePageData<Detail>(page,row.id,pending),[error,fail]=useState(""),[metric,pick]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    fail("");select(0);
    apiFetch<Detail>(url+"?id="+row.id+"&page="+page+(pending?recent?"&state=recent":"&pending=1":""),{signal:c.signal})
      .then(v=>{if(!c.signal.aborted)show(v);}).catch(e=>{if(!c.signal.aborted)fail(err(e));});
    return ()=>c.abort();
  },[row.id,page,pending,recent]);
  const s=data?.samples[index];
  const keys=Object.keys(s?.values??{}).filter(k=>metrics[k]);
  const trigger=keys.find(k=>s?.reasons.some(reason=>reason.startsWith(metrics[k][0])));
  const selected=keys.includes(metric)?metric:trigger??keys[0];
  const compared=s&&keys.some(k=>usable(s,k));
  const limited=s&&biased(s);
  const history=s?.observed;
  const traffic=s?.reference.traffic;
  const partial=s?.decision==="blocked"&&!!traffic?.values.requests;
  const learning=partial||s?.decision==="ready"||s?.decision==="normal";
  const historicalOnly=limited&&s.priority>0&&s.reasons.length>0&&s.reasons.every(reason=>
    keys.some(k=>volumeMetric(k)&&reason.startsWith(metrics[k][0])));
  return <section className={panel+" space-y-5 p-4 sm:p-5"}>
    <div className="space-y-2"><p className={muted}>{row.node} · {dimensions[row.kind]} · {category(row)||"资源指标"}</p>
      <h3 className="break-all text-base font-semibold">{row.label}</h3></div>
    {row.pending>0&&<div className="flex gap-2">{[true,false].map(v=><button key={String(v)} aria-pressed={pending===v}
      className={button+(pending===v?" "+accent+" bg-cyan-500/10":"")} onClick={()=>{only(v);turn(1);}}>{v?(recent?"近 24 小时待核实 "+row.recentCount:"待核实 "+row.pending):"全部窗口"}</button>)}</div>}
    {error?<p role="alert">{error}</p>:!data?<p>正在读取样本…</p>:!s?<p>本页没有记录，请刷新。</p>:<>
      {data.total>12&&<Pagination compact total={data.total} page={page} pageSize={12} onPageChange={turn}/>}
      <Select disabled={paging} ariaLabel="查看历史样本" value={String(index)} onChange={v=>select(Number(v))}
        options={data.samples.map((r,i)=>({value:String(i),label:stamp(r.at)+" 起 · "+(r.decision==="blocked"&&r.reference.traffic?.values.requests?"部分参与学习":decisions[r.decision])+" · "+r.period}))}/>
      {paging?<p role="status">正在读取样本…</p>:<>
      <div className={"space-y-2 rounded-lg p-3.5 text-xs leading-5 "+(s.priority?"border border-amber-200 bg-amber-50/70 dark:border-amber-500/30 dark:bg-amber-500/10":"bg-slate-400/5")}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <b className={"text-sm "+(s.priority?warn:accent)}>
            {historicalOnly?"历史偏离 · 当时的参考样本有偏差":s.priority>0?"发现异常偏离 · "+["","一般关注","重点核实","优先调查"][s.priority]:partial?"部分请求参与流量学习":s.decision==="blocked"?"当前窗口不参与学习":!compared?"参考样本不足，暂不判断常态":"未触发偏离规则"}
          </b>
          <span className={muted}>{partial?"安全样本隔离":decisions[s.decision]} · {s.period}</span>
        </div>
        {traffic&&<div className="space-y-1 border-t border-slate-400/25 pt-2">
          <p>流量学习覆盖率 <strong className={accent}>{num(100*(learning?traffic.values.requests:0)/s.values.requests)}%</strong>
            {" · "}{learning?traffic.values.requests:0} / {s.values.requests} 次请求 · 其中可信行为 {learning?traffic.trusted:0} 次</p>
          <p className={muted}>仅日志观测 {traffic.logs} 次，缺少可信身份时仅用于业务和 API 流量统计。</p>
          <p className={muted}>按请求排除 · 风险或字段待核实 {traffic.risk} 次 · 观测不完整 {traffic.incomplete} 次 · 依据不足 {traffic.uncertain} 次</p>
          {!learning&&<p className={warn}>当前处置状态下，整个窗口暂不参与学习。</p>}
          {partial&&<p>流量样本采用 {display("bytes",traffic.values.bytes)}，下表当前值保留完整观测。安全指标和行为特征仍隔离。</p>}
          {s.reference.strict&&<p className={muted}>安全指标单独参考 {s.reference.strict.windows} 个完整准入窗口。</p>}
        </div>}
        {limited&&<p className={warn}>同期多数窗口被隔离，少量合格样本无法代表常规流量。请求量、接口数、响应量等暂停倍数比较。</p>}
        {historicalOnly?<details><summary className="cursor-pointer">查看原始触发依据（保留历史记录）</summary>
          <p>{s.reasons.join("、")}</p></details>:s.reasons.length>0?<ul className="list-disc space-y-1 pl-4 text-slate-800 dark:text-slate-100">
          {s.reasons.map(v=><li key={v}>{v}</li>)}
        </ul>:<p className={muted}>{s.blockers.length?"原因："+s.blockers.join("、")+"（"+blockerHelp(s.blockers)+"）":compared?"已对比具备参考样本的指标。":"等待积累可比窗口。"}</p>}
        {sparseErrors(s.values)&&<p>本窗口仅 {s.values.requests} 次请求，失败不足 3 次，错误率仅供参考。</p>}
        {s.incidentId&&<a className={"inline-block font-medium "+accent} href={"#incident="+s.incidentId}>查看关联业务事件 →</a>}
        <div className="mt-2 space-y-1 border-t border-slate-400/25 pt-2">
            <p>学习阶段 · {limited?"流量样本不足":stages[s.reference.state]} · {learningProgress(s.reference)}{!limited&&!row.control.frozen&&" · "+nextStage(s.reference)}</p>
            {history&&<p>同类日期同期 · {history.days} 天，共 {history.total} 个有流量的完整窗口，{history.admitted} 个可用于流量学习，{history.isolated} 个因隔离无法使用。</p>}
            {limited&&history&&<p>同期实测中位数包含待核实和隔离窗口，仅供对照，不作为正常基线。</p>}
            {limited&&s.blockers.length>0&&<p>{blockerHelp(s.blockers)}</p>}
            {!limited&&s.reference.basis&&s.reference.confidence&&s.reference.windows>0&&<p>
              对比参考 · {{hour:"同类日期同一小时",band:"同类日期相同时段",recent:"近期历史"}[s.reference.basis]}
              （{{high:"高",medium:"中",low:"低"}[s.reference.confidence]}置信度） · 已积累 {s.reference.days} 天 / {s.reference.windows} 个有效窗口
              {s.reference.observationOnly&&" · 仅参考用途待核实的流量"}</p>}
        </div>
        <details className="pt-1">
          <summary className="cursor-pointer text-slate-500 hover:text-cyan-700 dark:text-slate-400 dark:hover:text-cyan-300">查看分类与隔离依据</summary>
          <div className="mt-2 space-y-1 border-t border-slate-200/80 pt-2 text-slate-600 dark:border-slate-700/80 dark:text-slate-300">
            {s.reference.classification?.length?<p>分类依据：{s.reference.classification.join("、")}</p>:
              row.cohort==="unknown"&&<p>该历史窗口未保存分类依据，可在「行为分析 → 流量分类」查看访问记录。</p>}
            {!!s.blockers.length&&<p className={warn}>{partial?"部分隔离":"隔离原因"} · {s.blockers.join("、")}（{blockerHelp(s.blockers)}）</p>}
          </div>
        </details>
      </div>
      <div className="overflow-auto">
        <table className="w-full whitespace-nowrap text-right text-xs tabular-nums">
          <thead className={muted}><tr>{["监测指标","当前值",limited?"中位数":"平时中位数","正常参考区间",limited?"比较状态":"与平时对比"].map((v,i)=>
            <th key={v} className={"px-2 py-2 font-medium "+(!i?"text-left":"")}>{v}</th>)}</tr></thead>
          <tbody>{keys.map(k=>{
            const b=s.reference.metrics[k],n=s.values[k],ready=usable(s,k);
            const observed=limited&&history&&(k==="bytes"||k==="requests"||k==="apis")?history[k]:undefined;
            const ratio=limited&&volumeMetric(k)?"样本偏少":ready?(b.median?num(n/b.median)+" 倍":n?"平时为 0，本次突增":"持平"):(b&&b.n>=6?"样本天数积累中":`学习中 (${b?.n??0}/6)`);
            const high=ready&&s.reasons.some(reason=>reason.startsWith(metrics[k][0]));
            return <tr key={k} className={"border-t border-slate-200 dark:border-slate-800 "+(selected===k?"bg-cyan-500/5":"")}>
              <td className="text-left"><button className={"px-2 py-3 "+accent} onClick={()=>pick(k)}>{metrics[k][0]}</button></td>
              <td className="px-2 py-3 font-medium">{display(k,n)}</td>
              <td className="px-2 py-3">{ready?display(k,b.median):typeof observed==="number"?<><span className={muted}>同期实测 </span>{display(k,observed)}</>:"—"}</td>
              <td className="px-2 py-3">{ready?display(k,b.low)+" – "+display(k,b.high):"—"}</td>
              <td className={"px-2 py-3 "+(high?warn:"")}>{ratio}</td>
            </tr>;
          })}</tbody>
        </table>
      </div>
      <p className={muted}>点击任意指标名称可切换下方趋势图。参考区间为合格窗口的第 10～90 百分位。{keys.includes("bytes")&&"响应量为 5 分钟内的响应字节总和。"}</p>
      {selected&&<Trend samples={data.samples} metric={selected}/>}
      {!!(s.features.length||s.reference.usual.length)&&<details className="space-y-2 text-xs leading-5">
        <summary className="cursor-pointer">当前与常见通信、接口或来源</summary>
        <p className="break-all">当前 · {s.features.join("、")||"暂无"}</p><p className="break-all">参考窗口常见 · {s.reference.usual.join("、")||"尚无历史"}</p>
      </details>}
      <Manage key={s.at} sample={s} data={data} refresh={refresh}/>
      <details className="space-y-2 text-xs leading-5"><summary className="cursor-pointer">最近操作 · {data.audit.length}</summary>
        {data.audit.map((a,i)=><p key={i} className="break-all">{stamp(a.createdAt)} · {a.actor} · {a.action==="baseline.recheck"?"自动重评":actions[a.action.slice(9)]}
          {a.detailJson.at&&" · 样本 "+stamp(a.detailJson.at)} · {a.detailJson.note}</p>)}</details>
      </>}
    </>}
  </section>;
}

export default function BaselinesTab({initialRecent=false,peer}:{initialRecent?:boolean;peer?:{agentId:string;subject:string}}){
  const [data,show]=useState<List>(),[error,fail]=useState(""),[loading,busy]=useState(true);
  const [filters,set]=useState({agent:peer?.agentId??"",state:initialRecent?"recent":"",kind:peer?"network":"",q:peer?peer.subject+" 内网":""});
  const [page,turn]=useState(1),[rev,update]=useState(0),[id,select]=useState("");
  const changes=(values:Partial<typeof filters>)=>{set({...filters,...values});turn(1);select("");};
  const params=new URLSearchParams({page:String(page)});
  for(const [k,v] of Object.entries(filters))if(v)params.set(k,v);
  const query=params.toString();
  useEffect(()=>{
    busy(true);fail("");
    const c=new AbortController();
    const delay=filters.q?180:0;
    const timer=setTimeout(()=>apiFetch<List>(url+"?"+query,{signal:c.signal})
      .then(v=>{if(!c.signal.aborted)show(v);})
      .catch(e=>{if(!c.signal.aborted)fail(err(e));})
      .finally(()=>{if(!c.signal.aborted)busy(false);}),delay);
    return ()=>{clearTimeout(timer);c.abort();};
  },[query,rev,filters.q]);
  const stats=data?.counts[0],current=data?.rows.find(r=>r.id===id)??data?.rows[0];
  return <div className="space-y-4 text-sm">
    <section className={panel+" space-y-4 p-4 sm:p-5"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2"><Activity size={18} className={accent}/><h2 className="font-semibold">行为基线 · 常态监测与偏离核实</h2>
          <span className={muted}>{stats?.latest?"更新至 "+stamp(stats.latest):"等待首个完整窗口"}</span></div>
        <button className={button+" inline-flex items-center gap-2"} onClick={()=>update(v=>v+1)}><RefreshCw size={14}/>刷新</button>
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {([
          ["近 24 小时偏离",stats?.recent,"待核实对象 · 按最高优先级排序","recent",stats?.recent?warn:""],
          ["全部待核实",stats?.pending,"包含历史未处理偏离","pending",stats?.pending?warn:""],
          ["稳定监测中",stats?.stable,"含稳定及成熟阶段","stable",accent],
          ["样本学习中",stats?.learning,"正在积累历史窗口","learning",""],
          ["监测对象总数",stats?.objects,"基础及以上占比 "+(stats?.objects?num(stats.covered*100/stats.objects)+"%":"—"),"",""],
        ] as const).map(([k,v,hint,targetState,tone])=>{
          const activeCard=filters.state===targetState&&targetState!=="";
          return <button type="button" key={k} onClick={()=>changes({state:filters.state===targetState?"":targetState})}
            className={"space-y-1 rounded-lg border p-3 text-left transition hover:border-cyan-500 "+(activeCard?"border-cyan-600 bg-cyan-500/5 ring-1 ring-inset ring-cyan-600":"border-transparent bg-slate-400/5")}>
            <p className={muted}>{k}</p>
            <p className={"text-xl font-semibold tabular-nums "+tone}>{v??"—"}</p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>
          </button>;
        })}
      </div>
      <details className={muted}>
        <summary className="cursor-pointer hover:text-cyan-700 dark:hover:text-cyan-300">
          系统每 5 分钟自动对比当前与历史同期波动，发现异常偏离时置顶提示（点此展开计算规则）
          {!!stats?.rechecking&&<span className={accent}> · 正在重评 {stats.rechecking} 个历史窗口</span>}
        </summary>
        <p className="mt-1.5">学习节奏：30 分钟初期观察 → 24 小时基础监测 → 3 天初步基线 → 7 天稳定基线 → 30 个有效日成熟基线。优先对比同类日期同一小时，其次对比相同时段，样本不足时参考近期历史。用户访问按请求筛选，流量按中位数、分位数和中位绝对偏差估算，安全指标只使用完整准入窗口。同期多数流量窗口被隔离时，暂停流量倍数比较。</p>
      </details>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Select ariaLabel="基线维度" value={filters.kind} onChange={kind=>changes({kind})} options={options({"":"全部维度",...dimensions})}/>
        <Select ariaLabel="采集节点" value={filters.agent} onChange={agent=>changes({agent})} options={[{value:"",label:"全部节点"},...(data?.agents??[]).map(a=>({value:a.id,label:a.name}))]}/>
        <Select ariaLabel="基线状态" value={filters.state} onChange={state=>changes({state})} options={options(stateFilterOptions)}/>
        <Input type="search" aria-label="搜索基线对象" placeholder="搜索业务、地址、接口或进程" maxLength={100} leftIcon={<Search size={15}/>} value={filters.q} onChange={e=>changes({q:e.target.value})}/>
      </div>
    </section>
    {error?<p className={warn} role="alert">{error}</p>:loading&&!data?<p role="status">正在读取基线…</p>:!current||!data||!stats?
      <section className={panel+" p-8 text-center"}>暂无符合条件的基线对象。请检查筛选条件和采集状态，首个完整窗口入库后刷新查看。
        {page>1&&<button className={button} onClick={()=>turn(1)}>回到首页</button>}</section>:
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <div className={panel+" flex min-h-0 max-h-[68dvh] flex-col gap-3 p-3 xl:min-h-96 xl:max-h-none xl:[contain:size]"}>
          <PageViewport fill page={page} pageSize={12} total={stats.total} loading={loading} className="space-y-2 p-1">
            {data.rows.map(r=>{
              const active=current.id===r.id;
              const limited=biasedTraffic(r.pendingCoverage)&&Object.entries(metrics).some(([key,[label]])=>
                volumeMetric(key)&&r.pendingReason?.startsWith(label));
              return <button key={r.id} aria-pressed={active} onClick={()=>select(r.id)}
                className={"block w-full space-y-2 rounded-lg border p-3 text-left hover:border-cyan-600 "+(active?"border-cyan-600 bg-cyan-500/5":"border-slate-200 dark:border-slate-800")}>
                <span className={"flex items-center justify-between gap-2 "+muted}><span>{dimensions[r.kind]} · {category(r)||"资源指标"}</span>
                  <span className={r.peak?warn:accent}>{r.status==="blocked"&&r.partial?"部分参与学习":states[r.status]}{r.pending>0&&" · "+(filters.state==="recent"?r.recentCount:r.pending)+" 窗口"}</span></span>
                <strong className="flex items-center justify-between gap-2"><span className="line-clamp-2 break-all">{r.label}</span><ChevronRight className="shrink-0" size={16}/></strong>
                {!!r.lastPending&&<span className={"block text-xs leading-5 "+(r.peak>=2?"font-semibold text-rose-700 dark:text-rose-300":warn)}>
                  {r.peak>0&&"最高等级 · "+["","一般关注","重点核实","优先调查"][r.peak]+" · "}最近偏离 {stamp(r.lastPending)} · {limited&&r.pendingCoverage?`同期仅 ${r.pendingCoverage.admitted}/${r.pendingCoverage.total} 个窗口合格，原判断需复核`:r.pendingReason||"核对样本"}
                </span>}
                <span className={"block "+muted}>{r.node} · {stamp(r.latest)}</span>
                <span className={"block "+muted}>{r.state==="waiting"?(r.blockers[0]??"等待新的完整窗口"):r.state==="frozen"?"暂停积累，继续检测":learningProgress(r)}</span>
              </button>;
            })}
          </PageViewport>
          <Pagination compact page={page} pageSize={12} total={stats.total} onPageChange={p=>{turn(p);select("");}}/>
        </div>
        {!loading&&<Inspector recent={filters.state==="recent"} key={current.id+":"+rev+":"+filters.state} row={current} refresh={()=>update(v=>v+1)}/>}
      </div>}
  </div>;
}
