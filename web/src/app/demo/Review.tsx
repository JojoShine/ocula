import {useEffect,useState} from "react";
import {ChevronDown,FileText} from "lucide-react";
import {RiskStatistics} from "@/components/RiskStatistics";
import {categoryLabels,type FactCategory} from "@/lib/risk-review";
import {FACT_STATUS_LABEL,SEVERITY_LABEL} from "@/lib/ui-types";
import {counts,go,incidents,risks,type Risk,type Props} from "./experience";
import {overview} from "./samples";
import {actions,active,button,Endpoint,Explorer,History,Jump,muted,primary} from "./Explorer";

const categories=Object.keys(categoryLabels).filter((key):key is FactCategory=>Object.hasOwn(categoryLabels,key));
type View=FactCategory|"done";

export function Packet({row}:{row:Risk}) {
  const [visible,reveal]=useState(false);
  useEffect(()=>{
    if (!visible) return;
    const timer=setTimeout(()=>reveal(false),60000);
    return ()=>clearTimeout(timer);
  },[visible]);
  const {service:s,id}=row;
  const personal=id==="members"||id==="orders";
  const data=visible && personal ? id==="members"?{total:168,contact:{phone:"00000000042"}}:
    {order:"DEMO-042",buyer:{email:"alex@example.com"},status:"处理中"} : row.response;
  return <details className="group rounded-lg border border-slate-200 dark:border-slate-800"
    onToggle={e=>{if(!e.currentTarget.open) reveal(false);}}>
    <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 p-3 text-sm">
      <FileText size={16} className="text-cyan-600"/>查看请求与响应
      <span className={muted}>HTTP {row.http} · 虚构样本</span>
      <ChevronDown size={16} className="ml-auto group-open:rotate-180"/>
    </summary>
    <div className="space-y-3 px-3 pb-3">
      {personal && <div className={actions}>
        <button className={button} onClick={()=>reveal(!visible)}>{visible?"隐藏明文":"查看模拟业务明文"}</button>
        {visible && <span className={muted}>60 秒后自动隐藏</span>}
      </div>}
      <pre className="whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-4 text-xs leading-6 text-slate-200">{s.method} {s.path} HTTP/1.1{"\n"}Host: {s.host}
        {id==="payments"?'\n\n{"username":"demo","password":"[已遮蔽]"}':id==="catalog"?"\n\nq=[已遮蔽]":""}
        {"\n\nHTTP/1.1 "+row.http+"\n"+(id==="delivery"?"Server: DemoGateway/2.4":"Content-Type: application/json\n\n"+JSON.stringify(data,null,2))}</pre>
    </div>
  </details>;
}

export function Review({id,state,change,attempts=false}:Props & {attempts?:boolean}) {
  const rows=risks(state);
  const focused=rows.find(row=>row.id===id);
  const [view,select]=useState<View>(attempts?"attack":focused?.done?"done":focused?.category??(id==="confirmed"?"confirmed":"vulnerabilities"));
  const [pick,setPick]=useState(id);
  const totals=counts(rows);
  const done=rows.filter(r=>r.done).length;
  const filtered=rows.filter(r=>view==="done"?r.done:!r.done && (view==="vulnerabilities"?["confirmed","potential"].includes(r.category):r.category===view));
  const report=overview(rows);
  function decide(row:Risk,status:Risk["status"]) {
    change(row.id,FACT_STATUS_LABEL[status],{decisions:{...state.decisions,[row.id]:status}});
    setPick(row.id);
    select(status==="confirmed"?"confirmed":"done");
  }
  return <Explorer key={view} id={pick} empty="当前分类没有记录，可切换分类查看其他样例。"
    toolbar={attempts?<Jump tab="attack-events">查看攻击来源与时间分布</Jump>:
      <RiskStatistics sample={report} onNavigateTab={(tab,context)=>go(tab,context?.factId??context?.assetId??context?.dataType??rows.find(r=>r.code===context?.ruleCode)?.id)}/>}
    items={filtered.map(r=>({id:r.id,name:r.name,summary:r.service.method+" "+r.service.host+r.service.path,
      search:r.code+" "+r.service.name,status:r.done?FACT_STATUS_LABEL[r.status]:categoryLabels[r.category],
      detail:<>
        <Endpoint service={r.service}/>
        <div className={actions}>
          <b className={r.severity==="high"?"text-rose-600 dark:text-rose-400":"text-amber-700 dark:text-amber-400"}>{SEVERITY_LABEL[r.severity]} · P{r.score}</b>
          <code className="break-all text-xs">{r.code}</code>
          <span className={muted}>{r.service.name} · {r.id==="delivery"?"主动自查":"被动流量"}</span>
        </div>
        <div className="space-y-2"><h3 className="font-semibold">判定依据</h3><p>{r.reason}</p>
          <p className={muted}>命中位置　<code>{r.field}</code>　·　HTTP {r.http}</p></div>
        <Packet row={r}/>
        <section className="space-y-2 rounded-lg border border-teal-500/20 bg-teal-500/5 p-4">
          <h3 className="font-medium text-teal-700 dark:text-teal-300">处置建议</h3><p>{r.remediation}</p>
        </section>
        {!r.done && r.category!=="attack" && <div className={actions}>
          {r.category==="potential" && <button className={primary} onClick={()=>decide(r,"confirmed")}>确认风险</button>}
          <button className={button} onClick={()=>decide(r,"fixed")}>标记已修复</button>
          {r.category!=="confirmed"&&<button className={button} onClick={()=>decide(r,"false_positive")}>标记误报</button>}
        </div>}
        <div className={actions}>
          {r.category==="attack"&&<Jump tab="attack-events" id={r.id}>查看攻击分析</Jump>}
          {incidents(state).some(t=>t.id===r.id)&&<Jump tab="incidents" id={r.id}>关联事件</Jump>}
          <Jump tab="assets" id={r.id}>接口详情</Jump><Jump tab="graph" id={r.id}>关联溯源</Jump>
        </div>
        <History state={state} target={r.id}/>
      </>}))}>
    {attempts?<p className={muted}>按接口和规则汇总。仅凭攻击特征或 HTTP 200 无法认定攻击成功。</p>:
      <div className="flex flex-wrap gap-2" role="group" aria-label="按风险分类筛选">
        {categories.map(k=><button key={k} className={button+active} aria-pressed={k===view}
          onClick={()=>{setPick("");select(k);}}>{categoryLabels[k]} <b className="tabular-nums">{totals[k]}</b></button>)}
        <button className={button+active} aria-pressed={view==="done"} onClick={()=>select("done")}>已处置 {done}</button>
      </div>}
  </Explorer>;
}
