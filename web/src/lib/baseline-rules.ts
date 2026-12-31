import { z } from "zod";

export const dimensions={business:"业务系统",api:"API",actor:"访问主体",ip:"来源 IP",host:"主机",process:"进程",network:"网络目标"};
export type Dimension=keyof typeof dimensions;
export const decisions:Record<string,string>={moved:"已重新归类",ready:"允许学习",normal:"确认正常",pending:"偏离待核实",watch:"持续观察",excluded:"已排除",confirmed:"已转事件",blocked:"样本隔离",frozen:"冻结期间"};
export const step=300000,day=86400000;
export const controlSchema=z.object({
  frozen:z.number().optional(),since:z.number().optional(),
  mode:z.enum(["known","watch","activity"]).optional(),until:z.number().optional(),from:z.number().optional(),
  start:z.number().optional(),end:z.number().optional(),name:z.string().optional(),
});
export type Control=z.infer<typeof controlSchema>;
export const valuesSchema=z.record(z.number().finite());
export type Values=z.infer<typeof valuesSchema>;
export const trafficSchema=z.object({
  values:valuesSchema,logs:z.number(),trusted:z.number(),risk:z.number(),incomplete:z.number(),uncertain:z.number(),
});
export type Traffic=z.infer<typeof trafficSchema>;
export const referenceSchema=z.object({
  traffic:trafficSchema.optional(),
  strict:z.object({basis:z.enum(["hour","band","recent"]),windows:z.number(),early:z.boolean()}).optional(),
  coverage:z.object({total:z.number(),days:z.number(),admitted:z.number(),isolated:z.number()}).optional(),
  days:z.number(),windows:z.number(),state:z.enum(["waiting","learning","observe","basic","initial","stable","mature"]),
  classification:z.array(z.string()).optional(),
  basis:z.enum(["hour","band","recent"]).optional(),confidence:z.enum(["high","medium","low"]).optional(),
  elapsed:z.number().optional(),eligible:z.number().optional(),eligibleDays:z.number().optional(),observationOnly:z.boolean().optional(),
  metrics:z.record(z.object({low:z.number(),median:z.number(),high:z.number(),n:z.number(),days:z.number()})),
  usual:z.array(z.string()),recent:z.array(z.number()),span:z.number(),
});
export type Reference=z.infer<typeof referenceSchema>;
export const stages={waiting:"等待采集",learning:"学习中",observe:"初始观察",basic:"基础基线",initial:"初步基线",stable:"稳定基线",mature:"成熟基线"};
export const metrics:Record<string,[string,string,number]>={
  requests:["请求","次",100],sources:["来源 IP","个",20],actors:["凭据主体","个",20],apis:["接口","个",10],systems:["业务","个",3],
  sensitive:["不同高敏值","个",20],downloads:["下载","次",3],bytes:["响应量","B",5242880],errors:["错误率","%",10],
  tx:["发出","B",5242880],rx:["收到","B",5242880],connections:["连接","组",30],peers:["目标","个",5],duration:["最长持续","秒",1800],
  cpu:["CPU","%",60],memory:["内存","%",70],disk:["磁盘","%",80],txBps:["发送速率","bps",1048576],
  rxBps:["接收速率","bps",1048576],tcp:["TCP 连接","个",50],load1:["系统负载","",3],
};

// State Council calendar, 国办发明电〔2025〕7号 / 〔2026〕10号. Beijing local dates.
const holidays=["20260101-03","20260215-23","20260404-06","20260501-05","20260619-21","20260925-27","20261001-07",
  "20270101-03","20270205-13","20270403-05","20270501-05","20270609-09","20270915-15","20271001-07"];
const workdays=new Set(["20260104","20260214","20260228","20260509","20260920","20261010","20270131","20270214","20270508","20270926","20271009"]);
export const localDay=(ms:number)=>new Date(ms+28800000).toISOString().slice(0,10).replaceAll("-","");
export function calendar(ms:number){
  const d=localDay(ms);
  if(workdays.has(d))return "工作日";
  if(holidays.some(v=>d>=v.slice(0,8)&&d<=v.slice(0,6)+v.slice(-2)))return "节假日";
  return [0,6].includes(new Date(ms+28800000).getUTCDay())?"周末":"工作日";
}
export function activeMode(c:Control,ms:number){
  return (c.from??0)<=ms&&ms<(c.until??Infinity)?c.mode:undefined;
}
export function periodAt(ms:number,c:Control){
  const hour=new Date(ms+28800000).getUTCHours(),start=c.start??8,end=c.end??18;
  const band=start<end?hour>=start&&hour<end:hour>=start||hour<end;
  const prefix=activeMode(c,ms)==="activity"?"活动 · "+c.name:calendar(ms);
  return prefix+" · "+(band?"业务时段":hour<6||hour>=22?"夜间":"非工作时段")+(c.start===undefined?" · "+hour+" 时":" · 自定义");
}
export type History={at:Date;decision:string;values:Values;features:string[];traffic?:Traffic};
function quantile(v:number[],q:number){
  const offset=(v.length-1)*q,i=Math.floor(offset);
  return v[i]+((v[i+1]??v[i])-v[i])*(offset-i);
}
// Sorted, admitted timestamps only. Select before loading potentially large metric and feature payloads.
export function referencePlan(times:number[],at:number,c:Control,span:number,observationOnly=false){
  const cut=Math.min(at,c.frozen??at);
  const activity=activeMode(c,at)==="activity";
  const from=Math.max(c.since??0,cut-span*day,activity?c.from??0:0);
  const valid=times.filter(t=>t>=from&&t+step<=cut&&(activeMode(c,t)==="activity")===activity);
  const eligible=valid.length,elapsed=eligible?cut-valid[0]:0;
  const date=(t:number)=>Math.floor((t+28800000)/day);
  const distinct=(ts:number[])=>new Set(ts.map(date)).size;
  const eligibleDays=distinct(valid);
  const state:Reference["state"]=!eligible?"waiting":eligible<6||elapsed<6*step?"learning":
    observationOnly||elapsed<day?"observe":eligibleDays<3||elapsed<3*day?"basic":
    eligible<12||elapsed<7*day?"initial":eligibleDays<30?"stable":"mature";
  const target=periodAt(at,c),band=target.slice(0,target.lastIndexOf(" · "));
  const exact:number[]=[],similar:number[]=[];
  let hour=-1,period="";
  if(!observationOnly&&eligibleDays>=3)for(const t of valid){
    if(date(t)===date(at))continue;
    if(Math.floor(t/3600000)!==hour){hour=Math.floor(t/3600000);period=periodAt(t,c);}
    if(period===target&&c.start===undefined)exact.push(t);
    if(period.slice(0,period.lastIndexOf(" · "))===band)similar.push(t);
  }
  const enough=(ts:number[])=>ts.length>=6&&distinct(ts)>=3;
  const basis:NonNullable<Reference["basis"]>=enough(exact)?"hour":enough(similar)?"band":"recent";
  const selected=basis==="hour"?exact:basis==="band"?similar.slice(-3*288):valid.slice(-288);
  const confidence:NonNullable<Reference["confidence"]>=basis==="hour"?"high":basis==="band"?"medium":"low";
  return {times:selected,info:{span,state,eligible,eligibleDays,elapsed,basis,confidence,observationOnly,
    days:distinct(selected),windows:selected.length}};
}

export function reference(history:History[],at:number,control:Control,span:number):Reference{
  const rows=history.filter(h=>["ready","normal"].includes(h.decision)).sort((a,b)=>+a.at-+b.at);
  const plan=referencePlan(rows.map(r=>+r.at),at,control,span);
  const selected=new Set(plan.times);
  return summarize(rows.filter(h=>selected.has(+h.at)),plan.info);
}

// Only the volume metrics use filtered requests. Keep security statistics and
// feature history on the fully admitted plan, even when it covers a different period.
export function trafficReference(strict:Reference,rows:History[],plan:ReturnType<typeof referencePlan>){
  const selected=new Set(plan.times);
  const volumes=rows.filter(h=>selected.has(+h.at)).map(h=>({
    ...h,features:[],values:h.traffic?.values??h.values,
  }));
  const ref=summarize(volumes,plan.info);
  ref.usual=strict.usual;
  ref.strict={basis:strict.basis??"recent",windows:strict.windows,early:strict.state==="observe"};
  for(const k of Object.keys(ref.metrics))if(!volumeMetric(k))delete ref.metrics[k];
  for(const [k,v] of Object.entries(strict.metrics))if(!volumeMetric(k))ref.metrics[k]=v;
  return ref;
}

export function summarize(rows:History[],info:ReturnType<typeof referencePlan>["info"]):Reference{
  const stats:Reference["metrics"]={};
  const popularity=new Map<string,number>();
  for(const h of rows)for(const f of h.features)popularity.set(f,1+(popularity.get(f)??0));
  for(const k of new Set(rows.flatMap(h=>Object.keys(h.values)))){
    if(!Object.hasOwn(metrics,k))continue;
    const valid=rows.filter(h=>h.values[k]!==undefined);
    const v=valid.map(h=>h.values[k]).sort((a,b)=>a-b);
    const median=quantile(v,.5);
    let high=quantile(v,.9);
    if(volumeMetric(k)&&v.length>=6){
      const mad=quantile(v.map(n=>Math.abs(n-median)).sort((a,b)=>a-b),.5);
      // Bound the influence of a single burst on P90 in small samples.
      if(mad>0)high=Math.min(high,median+4.5*mad);
      else if(v.filter(n=>n>median).length===1)high=median;
    }
    stats[k]={low:quantile(v,.1),median,high,n:v.length,days:new Set(valid.map(h=>localDay(+h.at))).size};
  }
  return {...info,
    metrics:stats,usual:[...popularity].sort((a,b)=>b[1]-a[1]).slice(0,16).map(([k])=>k),
    recent:rows.slice(-24).map(r=>+r.at)};
}

// A majority of quarantined traffic windows can leave only idle periods in
// the reference set. A spike alone (pending without blockers) is not a gap.
export function biasedTraffic(c:Reference["coverage"]){
  return !!c&&c.total>=6&&c.days>=3&&c.isolated*2>c.total&&c.admitted*2<c.total;
}
export function volumeMetric(key:string){
  return ["requests","apis","bytes","sources","actors","systems"].includes(key);
}
export function metricReady(b:Reference["metrics"][string],ref:Reference,key:string){
  if(volumeMetric(key)&&biasedTraffic(ref.coverage))return false;
  const basis=!volumeMetric(key)&&ref.strict?ref.strict.basis:ref.basis;
  return b.n>=6&&(basis==="recent"||b.days>=3);
}

export function sparseErrors(values:Values){
  return values.requests>0 && values.requests<10 && values.errors>0 &&
    Math.round(values.requests*values.errors/100)<3;
}

export function deviations(values:Values,ref:Reference){
  const reasons:string[]=[];

  for(const [key,n] of Object.entries(values)){
    // A single missed request can otherwise look like a 100-point outage.
    if(key==="errors"&&sparseErrors(values))continue;
    const b=ref.metrics[key],spec=metrics[key];
    if(!b||!spec||!metricReady(b,ref,key)||n<spec[2]||n<=b.high)continue;
    const strict=!volumeMetric(key)?ref.strict:undefined;
    const recent=(strict?.basis??ref.basis)==="recent",early=strict?.early??(ref.state==="observe");
    const factor=early?8:recent?6:key==="requests"?5:4;
    if(spec[1]==="%"?n-b.median<(early?25:recent?15:10):n<Math.max(1,b.median)*factor)continue;
    reasons.push(spec[0]+(b.median>0?"达到参考中位数的 "+(n/b.median).toFixed(1)+" 倍":"从参考中位数 0 升高"));
  }
  return reasons;
}

export function learningProgress(ref:Pick<Reference,"elapsed"|"eligible"|"days"|"windows"|"observationOnly">){
  if(ref.eligible==null)return "历史同期 · "+ref.days+" 天 / "+ref.windows+" 个窗口";
  const ms=ref.elapsed??0,d=Math.floor(ms/day),h=Math.floor(ms%day/3600000);
  const duration=d?d+" 天 "+h+" 小时":h?h+" 小时 "+Math.floor(ms%3600000/60000)+" 分钟":Math.floor(ms/60000)+" 分钟";
  return (ref.observationOnly?"独立观察":"已积累")+" "+duration+" · "+ref.eligible+" 个有效窗口";
}
export function nextStage(ref:Reference){
  if(ref.eligible==null)return "";
  if(biasedTraffic(ref.coverage))return "同期多数窗口被隔离，需核实流量分类和风险信号";
  if(ref.observationOnly)return "仅单独观察，请先核实流量用途";
  switch(ref.state){
    case "waiting":return "等待首个合格窗口";
    case "learning":return "初始观察需要 6 个有效窗口";
    case "observe":return "积累满 24 小时后建立基础基线";
    case "basic":return "初步基线需要满 3 天且有 3 个有效日，已有 "+ref.eligibleDays+" 天";
    case "initial":return "稳定基线需要满 7 天且有 12 个有效窗口";
    case "stable":return "成熟基线需要 30 个有效日，已有 "+ref.eligibleDays+" 天";
    case "mature":return "按最近 30 天滚动更新";
  }
}

export function blockerHelp(blockers:string[]){
  const hints=new Set<string>();
  for(const b of blockers){
    if(b.includes("用途"))hints.add("在流量分类中核对调用方和用途");
    else if(b.includes("中断")||b.includes("会话")||b.includes("缺少")||b.includes("上限"))hints.add("检查采集质量和节点上报，缺失的数据不补零");
    else if(b.includes("关注")||b.includes("白名单"))hints.add("核实标记及有效期");
    else hints.add("核实关联风险和字段，误报处置后重新评估");
  }
  return [...hints].join("。");
}
