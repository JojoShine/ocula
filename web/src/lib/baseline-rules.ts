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
export const referenceSchema=z.object({
  days:z.number(),windows:z.number(),state:z.enum(["waiting","learning","initial","stable"]),
  metrics:z.record(z.object({low:z.number(),median:z.number(),high:z.number(),n:z.number(),days:z.number()})),
  usual:z.array(z.string()),recent:z.array(z.number()),span:z.number(),
});
export type Reference=z.infer<typeof referenceSchema>;
export const stages={waiting:"等待采集",learning:"学习中",initial:"初步有效",stable:"稳定运行"};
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
export type History={at:Date;decision:string;values:Values;features:string[]};
function quantile(v:number[],q:number){
  const offset=(v.length-1)*q,i=Math.floor(offset);
  return v[i]+((v[i+1]??v[i])-v[i])*(offset-i);
}
export function reference(history:History[],at:number,control:Control,span:number):Reference{
  const cut=Math.min(at,control.frozen??at);
  const rows=history.filter(h=>["ready","normal"].includes(h.decision)&&+h.at>=Math.max(control.since??0,cut-span*day)
    &&+h.at+step<=cut && localDay(+h.at)!==localDay(at) && periodAt(+h.at,control)===periodAt(at,control));
  const days=new Set(rows.map(h=>localDay(+h.at))).size,windows=rows.length;
  const stats:Reference["metrics"]={};
  const popularity=new Map<string,number>();
  for(const h of rows)for(const f of h.features)popularity.set(f,1+(popularity.get(f)??0));
  for(const k of new Set(rows.flatMap(h=>Object.keys(h.values)))){
    if(!Object.hasOwn(metrics,k))continue;
    const valid=rows.filter(h=>h.values[k]!==undefined);
    const v=valid.map(h=>h.values[k]).sort((a,b)=>a-b);
    stats[k]={low:quantile(v,.1),median:quantile(v,.5),high:quantile(v,.9),n:v.length,days:new Set(valid.map(h=>localDay(+h.at))).size};
  }
  return {days,windows,span,state:windows>=12&&days>=(span===7?3:7)?"stable":windows>=6&&days>=3?"initial":windows?"learning":"waiting",
    metrics:stats,usual:[...popularity].sort((a,b)=>b[1]-a[1]).slice(0,16).map(([k])=>k),
    recent:rows.slice(-24).map(r=>+r.at)};
}

export function deviations(values:Values,ref:Reference){
  const reasons:string[]=[];
  for(const [key,n] of Object.entries(values)){
    const b=ref.metrics[key],spec=metrics[key];
    if(!b||!spec||b.n<6||b.days<3||n<spec[2]||n<=b.high)continue;
    if(spec[1]==="%"?n-b.median<10:n<Math.max(1,b.median)*(key==="requests"?5:4))continue;
    reasons.push(spec[0]+(b.median>0?"达到同期中位数的 "+(n/b.median).toFixed(1)+" 倍":"从同期中位数 0 升高"));
  }
  return reasons;
}

export function learningProgress(days:number,windows:number,span:number){
  const initial=days<3||windows<6;
  const d=Math.max(0,(initial||span===7?3:7)-days);
  const w=Math.max(0,(initial?6:12)-windows);
  if(!d&&!w)return "已达稳定条件";
  return (initial?"初步生效还需":"已初步生效，稳定还需")+[d?d+" 个同类日期":"",w?w+" 个有效窗口":""].filter(Boolean).join("、");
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
