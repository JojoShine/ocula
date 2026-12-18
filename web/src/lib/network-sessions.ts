import type { z } from "zod";
import type { flowRow } from "./flow-window";
import type { MarkSpec } from "./traffic-marks";

export const sessionSorts=["risk","tx","total","last","unknown","rx","protocol","direction","local","remote","zone","domain","process","business","mark"] as const;
export type SessionSort=typeof sessionSorts[number];
export type SortPreference={sort:SessionSort;order:"asc"|"desc"};
export type SessionRow=z.infer<typeof flowRow>&{
  self?:boolean;publicIp?:string;
  session:string;internal:boolean;mark?:MarkSpec;tags:string[];
  domainHint?:string;processHint?:string;shared?:boolean;business?:string;
  risk?:"confirmed"|"open"|"watch";
};
export type SessionProfile={location:string;isp?:string;provider?:string;asn?:number};
export const sessionZones=["all","internal","public","inbound","outbound","self","unknown"] as const;
export type SessionFilter={zone:typeof sessionZones[number];domain:string;process:string;businessId:string};
export const sessionColumns:Record<SessionSort,string>={
  last:"最近通信",remote:"对端",direction:"发起方向",local:"本机",zone:"通信范围",protocol:"协议",
  tx:"本机发出",rx:"本机收到",total:"总流量",risk:"外联线索",
  process:"进程",domain:"DNS 关联",business:"业务系统",unknown:"识别情况",mark:"用途与标记",
};
export function sessionDirection(r:SessionRow){
  const inbound=r.direction==="in"||r.direction==="udp_in";
  const outbound=r.direction==="out"||r.direction==="udp_out";
  const arrow=inbound?"→":outbound?"←":"—";
  const zone=r.self?"本机通信":r.internal?"内网通信":"公网通信";
  const label=r.self?"本机通信":!inbound&&!outbound?"方向未知":
    (r.internal?"内网":"公网")+(inbound?"入站":"出站");
  return {inbound,outbound,arrow,zone,label:(r.direction?.startsWith("udp_")?"推测":"")+label};
}
function matchesZone(r:SessionRow,zone:SessionFilter["zone"]){
  if(zone==="all")return true;
  if(zone==="self"||r.self)return zone==="self"&&!!r.self;
  if(zone==="internal")return r.internal;
  if(zone==="public")return !r.internal;
  const {inbound,outbound}=sessionDirection(r);
  if(zone==="unknown")return !inbound&&!outbound;
  return !r.internal&&(zone==="inbound"?inbound:outbound);
}
export const riskLabel={confirmed:"已确认外联",open:"待核实外联",watch:"持续关注"};
export const identityLabel=(r:SessionRow)=>!r.mark?"未标记":r.mark.trust==="unknown"?"归属待查":"已标记";
export const defaultPreference:SortPreference={sort:"total",order:"desc"};
export function readPreference(saved:string|null):SortPreference{
  const [key,order,extra]=saved?.split(":")??[];
  const sort=sessionSorts.find(s=>s===key);
  return sort&&extra===undefined&&(order==="asc"||order==="desc")?{sort,order}:defaultPreference;
}

const collator=new Intl.Collator("zh-CN",{numeric:true});
const volume=(r:SessionRow)=>r.tx+r.rx;
function sortValue(r:SessionRow,key:SessionSort){
  switch(key){
    case "risk":return r.risk?{confirmed:3,open:2,watch:1}[r.risk]:0;
    case "unknown":return (!r.mark||r.mark.trust==="unknown"?4:0)+Number(!r.process)+Number(!r.domain);
    case "total":return volume(r);
    case "zone":return sessionDirection(r).zone;
    case "domain":return r.domain??r.domainHint;
    case "process":return r.process??r.processHint;
    case "direction":return sessionDirection(r).label;
    case "remote":return r.remote+":"+r.remotePort;
    case "local":return r.local+":"+r.localPort;
    case "mark":return r.mark?.name;
    default:return r[key];
  }
}

export function sessionPage(rows:SessionRow[],q:SessionFilter&SortPreference&{page:number}){
  const process=q.process.toLowerCase(),domain=q.domain.toLowerCase();
  const filtered=rows.filter(r=>
    matchesZone(r,q.zone)&&
    (!process||(r.process??r.processHint??"").toLowerCase().includes(process))&&
    (!domain||(r.domain??r.domainHint??"").toLowerCase().includes(domain))&&
    (!q.businessId||(q.businessId==="__none__"?!r.mark?.businessId:r.mark?.businessId===q.businessId)));
  filtered.sort((a,b)=>{
    const x=sortValue(a,q.sort),y=sortValue(b,q.sort);
    if((x===undefined)!==(y===undefined))return x===undefined?1:-1;
    const diff=typeof x==="number"&&typeof y==="number"?x-y:collator.compare(String(x),String(y));
    return (q.order==="asc"?diff:-diff)||volume(b)-volume(a);
  });
  return {rows:filtered.slice((q.page-1)*50,q.page*50),total:filtered.length,unfiltered:rows.length};
}
