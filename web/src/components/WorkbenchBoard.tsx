"use client";

import type {ErrorWindow} from "./ServerErrors";
import { useState } from "react";
import dynamic from "next/dynamic";
import { Activity, ArrowUpRight, Boxes, CheckCircle2, ChevronRight, CircleAlert, Fingerprint, ShieldAlert, Siren } from "lucide-react";
import type { HealthPage, HealthState } from "@/lib/business-health";
import { formatTraffic, type NavTabId } from "@/lib/ui-types";
import type { Brief } from "./WorkbenchTasks";
import styles from "./WorkbenchBoard.module.css";

const SensitiveResponses=dynamic(()=>import("./SensitiveResponses"));

const format = (value?:number)=>value==null?"—":value.toLocaleString("zh-CN");
const compact = (n:number)=>n<1000000 ? format(n) : n.toLocaleString("zh-CN",{notation:"compact",maximumFractionDigits:1});
const clock = (at:number)=>new Date(at).toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit",hour12:false});
const states: [HealthState,string][] = [
  ["运行正常","var(--good)"],["业务空闲","var(--blue)"],["运行异常","var(--warn)"],
  ["业务故障","var(--bad)"],["监控不完整","var(--gap-color)"],
];
type Filter = keyof HealthPage["counts"];
type Props = {
  data:HealthPage;
  brief?:Brief;
  demo:boolean;
  filter:(state:Filter)=>void;
  go:(tab:NavTabId)=>void;
  open:(id:string,name:string,expected:number,failures:boolean)=>void;
  task:(id:string)=>void;
  onErrors?:(scope:ErrorWindow)=>void;
  onFact?:(id:string)=>void;
};

const series=[
  ["requests","请求量","var(--accent)"],
  ["failures","5xx","var(--warn)"],
  ["bytes","响应流量","var(--blue)"],
  ["sensitive","敏感数据响应","var(--purple)"],
] as const;
type Series = typeof series[number][0];

function ResponseCodes({data:{trend,traffic},open}:Pick<Props,"data">&{open?:()=>void}) {
  const recent=trend.slice(-5);
  const success=recent.reduce((n,p)=>n+p.success,0);
  const redirect=recent.reduce((n,p)=>n+p.redirect,0);
  const client=recent.reduce((n,p)=>n+p.clientErrors,0);
  const {requests,failures}=traffic;
  const groups=[
    ["2xx 成功",success,"var(--good)"],["3xx 重定向",redirect,"var(--blue)"],
    ["4xx 客户端错误",client,"var(--warn)"],["5xx 服务端错误",failures,"var(--bad)"],
    ["其他 / 未知",requests-success-redirect-client-failures,"var(--gap-color)"],
  ] as const;
  return <section>
    <header><h2>HTTP 响应分布</h2><small>近 5 分钟</small></header>
    {!requests ? <div className={styles.empty}>暂无业务请求</div> : <>
      <div className={styles.stack} aria-hidden="true">
        {groups.map(([name,n,color])=><i key={name} style={{width:100*n/requests+"%",background:color}}/>)}
      </div>
      <div className={styles.codes}>
        {groups.map(([name,n,color])=><div key={name}>
          <i style={{background:color}}/>{open&&name.startsWith("5xx")?<button onClick={open}>{name} ↗</button>:name}<b>{compact(n)}</b>
          <small>{n>0 && n/requests<.001?"<0.1":+(100*n/requests).toFixed(1)}%</small>
        </div>)}
      </div>
    </>}
  </section>;
}

function AttackChart({brief,go}:Pick<Props,"brief"|"go">) {
  const hours=brief?.attackHours;
  const peak=Math.max(1,...(hours??[]).map(h=>h.attempts+h.blocked+h.impacts));
  const [index,select]=useState<number>();
  const hovered=index===undefined?undefined:hours?.[index];
  const summary=hovered??brief;
  const selected=index??23;
  return <section>
    <header><h2>攻击记录</h2><small>近 24 小时</small>
      <button onClick={()=>go("attack-events")}>详情<ArrowUpRight/></button>
    </header>
    {!brief || !hours || !summary ? <div className={styles.empty}>暂无统计数据</div> : <>
      <div className={styles.attackCaption}>
        <b>{hovered?clock(hovered.at)+" – "+clock(hovered.at+3600000):"共 "+format(brief.attacks)+" 条"}</b>
        <small>{hovered?"该小时":"每小时峰值 "+format(brief.attacks?peak:0)}</small>
      </div>
      {brief.attacks ? <div className={styles.histogram} onPointerLeave={()=>select(undefined)}
        role="slider" tabIndex={0} aria-label="按小时查看攻击记录" aria-valuemin={1} aria-valuemax={24}
        aria-valuenow={selected+1} aria-valuetext={hovered?clock(hovered.at)+" 起一小时，未见成功证据 "+hovered.attempts+"，已拦截 "+hovered.blocked+"，已证实影响 "+hovered.impacts:"近 24 小时"}
        onFocus={()=>select(i=>i??23)} onBlur={()=>select(undefined)}
        onKeyDown={e=>{
          const next={ArrowLeft:selected-1,ArrowRight:selected+1,Home:0,End:23}[e.key];
          if(next!==undefined){e.preventDefault();select(Math.max(0,Math.min(23,next)));}
          if(e.key==="Escape")select(undefined);
        }}>
        {hours.map((h,i)=><div key={h.at} onPointerEnter={()=>select(i)} onPointerDown={()=>select(i)} data-selected={index===i}>
          <i style={{height:h.impacts/peak*100+"%",background:"var(--bad)"}}/>
          <i style={{height:h.attempts/peak*100+"%",background:"var(--warn)"}}/>
          <i style={{height:h.blocked/peak*100+"%",background:"var(--blue)"}}/>
        </div>)}
      </div> : <div className={styles.empty}>近 24 小时无攻击记录</div>}
      <div className={styles.outcomes}>
        <span><b style={{color:"var(--blue)"}}>{compact(summary.blocked)}</b>已拦截</span>
        <span><b style={{color:"var(--warn)"}}>{compact(hovered?hovered.attempts:brief.attacks-brief.blocked-brief.impacts)}</b>未见成功证据</span>
        <span><b style={{color:"var(--bad)"}}>{compact(summary.impacts)}</b>已证实影响</span>
      </div>
    </>}
  </section>;
}


function Trend({data:{at,trend},field,onErrors}:Pick<Props,"data"|"onErrors">&{field:Series}) {
  const [cursor,point]=useState<number|null>(null);
  const max=Math.max(0,...trend.map(p=>p[field]));
  const display=field==="bytes"?formatTraffic:compact;
  const [,name,color]=series.find(([key])=>key===field)!;
  if (!trend.some(p=>p.requests)) return <div className={styles.empty}>近一小时未观测到已归属业务的 API 请求</div>;
  const step=Math.max(1,10**Math.floor(Math.log10(Math.max(1,max)/4)));
  const scale=4*Math.max(1,Math.ceil(max/4/step))*step;
  const x=(i:number)=>(i+0.5)*1000/trend.length;
  const y=(n:number)=>240-240*n/scale;
  const line=trend.map((p,i)=>(i?"L":"M")+x(i)+","+y(p[field])).join(" ");
  const index=Math.min(cursor??trend.length-1,trend.length-1);
  const selected=trend[index];
  const end=at-(trend.length-1-index)*60000;
  const label=clock(end-60000)+" – "+clock(end);
  const left=x(index)/10+"%";
  const drill=onErrors&&(field==="failures"||field==="requests")?(i:number)=>onErrors({
    at:at-(trend.length-1-i)*60000,minutes:1,expected:trend[i].failures,group:"assigned",
  }):undefined;
  return <div className={styles.plot} style={{color}}>
    {[0,1,2,3,4].map(i=><div key={i} className={styles.gridLine} style={{top:i*25+"%"}}><span>{display((4-i)*scale/4)}</span></div>)}
    <svg viewBox="0 0 1000 240" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="wb-area" x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".32"/>
          <stop offset="1" stopColor={color} stopOpacity=".015"/>
        </linearGradient>
      </defs>
      <path d={line+" L"+x(trend.length-1)+",240 L"+x(0)+",240 Z"} fill="url(#wb-area)"/>
      <path d={line} stroke={color} strokeWidth="2.4" vectorEffect="non-scaling-stroke" strokeLinejoin="round" fill="none"/>
      {field==="requests" && trend.map(({failures},i)=>failures>0 && <rect key={i} x={x(i)-5} y={Math.min(238,y(failures))}
        height={Math.max(2,240-y(failures))} width={10} rx="1" fill="var(--warn)"/>)}
    </svg>
    <div className={styles.times}>{[60,50,40,30,20,10,0].map(i=><span key={i}>{clock(at-i*60000)}</span>)}</div>
    <div className={styles.track} role="slider" tabIndex={0} aria-label={"按分钟查看"+name}
      aria-valuemin={1} aria-valuemax={trend.length} aria-valuenow={index+1}
      onClick={drill?e=>{
        const rect=e.currentTarget.getBoundingClientRect();
        drill(Math.max(0,Math.min(trend.length-1,Math.floor((e.clientX-rect.left)*trend.length/rect.width))));
      }:undefined}
      aria-valuetext={label+" "+name+" "+display(selected[field])}
      onKeyDown={e=>{
        if(drill&&(e.key==="Enter"||e.key===" ")){e.preventDefault();drill(index);return;}
        const next={ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:trend.length-1}[e.key];
        if (next!==undefined) {e.preventDefault();point(Math.max(0,Math.min(trend.length-1,next)));}
        if (e.key==="Escape") point(null);
      }}
      onFocus={()=>point(i=>i??trend.length-1)} onBlur={()=>point(null)}
      onPointerMove={e=>{
        const rect=e.currentTarget.getBoundingClientRect();
        point(Math.max(0,Math.min(trend.length-1,Math.floor((e.clientX-rect.left)*trend.length/rect.width))));
      }} onPointerLeave={e=>{if(e.pointerType!=="touch") point(null);}}>
      {cursor!==null && <div className={styles.guide} style={{left}}/>}
      <i style={{left,top:y(selected[field])/2.4+"%"}}/>
      {cursor!==null && <div className={styles.tooltip} style={{left,transform:index>=trend.length/2?"translateX(calc(-100% - 10px))":"translateX(10px)"}}>
        {label}<b>{name}　{display(selected[field])}</b>
        {field==="requests" && <b>5xx　{format(selected.failures)}</b>}
        {drill&&<b>点击查看该分钟 5xx 明细</b>}
      </div>}
    </div>
  </div>;
}

function Health({data:{counts},filter}:Pick<Props,"data"|"filter">) {
  const total=counts["全部业务"];
  let offset=0;
  return <div className={styles.distribution}>
    <button className={styles.ring} onClick={()=>filter("全部业务")} aria-label={"查看全部 "+total+" 个业务"}>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        <circle cx="50" cy="50" r="42" fill="none" stroke="var(--rail)" strokeWidth="9"/>
        {states.map(([name,color])=>{
          const start=offset;
          const length=100*counts[name]/total;
          offset+=length;
          if (!length) return null;
          const gap=length===100?0:Math.min(1,length/4);
          return <circle key={name} cx="50" cy="50" r="42" fill="none" stroke={color} strokeWidth="9"
            pathLength="100" strokeDasharray={(length-gap)+" 100"} strokeDashoffset={-start-gap/2}/>;
        })}
      </svg>
      <span><strong>{format(total)}</strong>业务总数</span>
    </button>
    <div className={styles.legend}>
      {states.map(([state,color])=><button key={state} onClick={()=>filter(state)}>
        <i style={{background:color}}/>{state}<b>{format(counts[state])}</b>
      </button>)}
    </div>
  </div>;
}

export function WorkbenchBoard({data,brief,go,filter,open,task,demo,onFact,onErrors}:Props) {
  const [detail,inspect]=useState<{at:number;expected:number}>();
  const {traffic,coverage,counts,trend,agents}=data;
  const [field,setField]=useState<Series>("requests");
  const [failures,byErrors]=useState(false);
  const top=failures?data.errors.map(r=>({id:r.id,name:r.name,value:r.failures})):
    data.top.map(r=>({id:r.id,name:r.name,value:r.requests}));
  const sensitive=trend.slice(-5).reduce((n,p)=>n+p.sensitive,0);
  const previous=trend.slice(-10,-5).reduce((sum,p)=>sum+p.requests,0);
  const change=previous?(traffic.requests/previous-1)*100:null;
  const total=counts["全部业务"];
  const showErrors=()=>onErrors?.({at:data.at,minutes:5,group:"assigned",expected:traffic.failures});
  const metrics=[
    {icon:Activity,label:"5 分钟请求量",value:compact(traffic.requests),color:"var(--accent)",action:()=>go("network"),
      note:change===null?"前 5 分钟无请求":"较前 5 分钟　"+(change>0?"+":"")+change.toFixed(1)+"%"},
    {icon:CircleAlert,label:"5xx 错误率",value:traffic.rate===null?"—":traffic.rate.toFixed(2)+"%",color:"var(--warn)",action:onErrors?showErrors:()=>{byErrors(true);setField("failures");},
      note:(traffic.known?"近 5 分钟　"+format(traffic.failures)+" 次":"暂无有效状态码")+(onErrors?" · 明细":"")},
    {icon:Fingerprint,label:"敏感数据响应",value:traffic.requests?compact(sensitive):"—",color:"var(--purple)",action:()=>inspect({at:data.at,expected:sensitive}),
      note:"近 5 分钟 · 查看明细"},
    {icon:Boxes,label:"已关联 API",value:compact(traffic.apis),color:"var(--blue)",action:()=>go("assets"),
      note:"24 小时新增 API　"+format(brief?.newApis)},
    {icon:ShieldAlert,label:brief?.categories?"待研判漏洞":"待处置风险",
      value:brief?.categories ? compact(brief.categories.vulnerabilities) : brief?.risks==null?"—":compact(brief.risks),
      color:"var(--bad)",action:()=>go("facts"),
      note:brief?.categories ? "已确认 "+format(brief.categories.confirmed)+" · 疑似 "+format(brief.categories.potential)
        : "严重及高危 "+format(brief?.urgent)+(brief?.pendingExternal?" · 待核对 "+format(brief.pendingExternal)+" 组":"")},
    {icon:Siren,label:"未结事件",value:format(brief?.total),color:"var(--warn)",action:()=>go("incidents"),
      note:"未关联告警　"+format(brief?.unlinked)},
  ];
  return <>
    {detail&&<SensitiveResponses {...detail} demo={demo} close={()=>inspect(undefined)} onFact={onFact}/>}
    <div className={styles.board}>
    <div className={styles.metrics}>
      {metrics.map(({icon:Icon,label,value,note,color,action})=><button key={label} onClick={action}>
        <span><Icon size={17} style={{color}}/>{label}</span>
        <strong>{value}</strong>
        <small>{note}</small>
      </button>)}
    </div>
    <section className={styles.trend}>
      <header><h2>API 趋势</h2><small>近 60 分钟</small>
        <div className={styles.switches}>
          {series.map(([key,label])=><button key={key} aria-pressed={field===key} onClick={()=>setField(key)}>{label}</button>)}
        </div>
      </header>
      <div className={styles.totals}>
        {series.map(([key,label,color])=>{
          const value=trend.reduce((n,p)=>n+p[key],0);
          return <span key={key}><i style={{background:color}}/>{label} <b>{key==="bytes"?formatTraffic(value):compact(value)}</b></span>;
        })}
      </div>
      <Trend data={data} field={field} onErrors={onErrors}/>
    </section>
    <ResponseCodes data={data} open={onErrors?showErrors:undefined}/>
    <section className={styles.health}>
      <header><h2>业务健康</h2><button onClick={()=>filter("需处理")}>需处理 {counts["需处理"]}<ChevronRight/></button></header>
      <Health data={data} filter={filter}/>
    </section>
    <section className={styles.rank}>
      <header><h2>业务排行</h2><small>近 5 分钟 · 不含健康检查</small>
        <div className={styles.switches}>
          <button aria-pressed={!failures} onClick={()=>byErrors(false)}>请求量</button>
          <button aria-pressed={failures} onClick={()=>byErrors(true)}>5xx</button>
        </div>
      </header>
      {!top.length ? <div className={styles.empty}>{failures && traffic.requests?"未观测到 5xx":"暂无业务请求"}</div> : <div className={styles.bars}>
        {top.map(({id,name,value},i)=><button key={id} onClick={()=>demo&&failures&&onErrors?onErrors({at:data.at,minutes:5,group:"assigned",business:id,label:name,expected:value}):open(id,name,value,failures)} title={name+" · 查看 "+format(value)+" 次"+(failures?" 5xx":"")+"访问记录"}>
          <small>0{i+1}</small><span className="truncate">{name}</span>
          <span className={styles.bar}><i style={{width:100*value/top[0].value+"%"}}/></span><b>{compact(value)}</b>
        </button>)}
      </div>}
    </section>
    <AttackChart brief={brief} go={go}/>
    <section className={styles.tasks}>
      <header>
        <h2 title="每个未结事件计一次，另计未关联的告警和第三方告警组">优先处理{brief?.pendingTotal!==undefined&&<span>{format(brief.pendingTotal)} 项</span>}</h2>
        <button onClick={()=>go("incidents")}>全部事件<ArrowUpRight/></button>
      </header>
      {(!!brief?.unlinked||!!brief?.outsideExternal)&&<div className={styles.taskLinks}>
        {!!brief.unlinked&&<button onClick={()=>go("alerts")}>独立告警 <b>{format(brief.unlinked)}</b></button>}
        {!!brief.outsideExternal&&<button onClick={()=>go("external-alerts")}>第三方告警 <b>{format(brief.outsideExternal)}</b></button>}
      </div>}
      {!brief?.tasks.length ? <div className={styles.empty}>{brief?<><CheckCircle2 size={22}/>{brief.pendingTotal?"请核对未关联告警":"暂无未结事件"}</>:"暂无事件数据"}</div> :
        <div className={styles.events}>{brief.tasks.slice(0,3).map(t=><button key={t.id} onClick={()=>task(t.id)} title={t.title}>
          <i style={{background:t.endedAt?"var(--gap-color)":t.severity==="critical"?"var(--bad)":t.severity==="high"?"var(--warn)":"var(--blue)"}}/>
          <span className="min-w-0"><b className="block truncate">{t.title}</b>
            <small className="block truncate">{t.businessName}　·　{t.endedAt?"待跟进":t.assignee||"未分派"}</small>
          </span><ChevronRight size={16}/>
        </button>)}</div>}
    </section>
    <section className={styles.coverage}>
      <header><h2>采集与覆盖</h2><button onClick={()=>go("agents")}>采集节点<ArrowUpRight/></button></header>
      <div className={styles.gauges}>
        {([
          ["Agent 采集正常",agents?.healthy??0,agents?.total??0,"var(--good)",()=>go("agents")],
          ["业务被动采集正常",coverage.passive,total,"var(--accent)",()=>filter("全部业务")],
          ["业务已启用主动检查",coverage.active,total,"var(--blue)",()=>filter("全部业务")],
        ] as const).map(([label,n,count,color,action])=>
          <button key={label} onClick={action}>
            <span>{label} <small>{n} / {count}</small><b>{count?+(100*n/count).toFixed(1)+"%":"—"}</b></span>
            <span className={styles.bar}><i style={{width:(count?100*n/count:0)+"%",background:color}}/></span>
          </button>)}
      </div>
    </section>
  </div></>;
}
