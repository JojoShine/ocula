import type { Incident, IncidentSignal, IncidentActivity } from "@prisma/client";
import { windowMs } from "./business-health";

export type Observation = Omit<IncidentSignal,"id"|"incidentId"|"observedAt"|"endedAt"|"uncertain"> & { businessId:string };
type Related=Pick<IncidentSignal,"kind"|"fingerprint"|"resource"|"title">;
type Anchor = Pick<Incident,"businessId"|"openedAt"|"id"> & {signals?:Related[]};
type Batch = { businessId:string; openedAt:Date; incidentId?:string; signals:Observation[] };

export function correlate(incoming:Observation[], open:Anchor[],requests:Map<string,string>|null=new Map()):Batch[] {
  const cause=(s:Related)=>requests?.get(s.fingerprint)??(s.kind==="host"||s.kind==="service"?JSON.stringify([s.kind,s.resource,s.title]):s.kind+":"+s.fingerprint);
  const prior=new Map(open.map(i=>[i.id,i.signals]));
  // Anchor on the first signal so a long series of unrelated alerts cannot extend the window.
  const batches:Batch[] = open.map(a=>({businessId:a.businessId,openedAt:a.openedAt,incidentId:a.id,signals:[]}));
  for (const signal of [...incoming].sort((a,b)=>+a.openedAt - +b.openedAt)) {
    const {businessId,openedAt} = signal;
    const batch = batches.find(b=>b.businessId===businessId &&
      (!requests||(b.incidentId?prior.get(b.incidentId)?.some(s=>cause(s)===cause(signal))??true:cause(b.signals[0])===cause(signal))) &&
      b.openedAt<=openedAt && +openedAt - +b.openedAt<=windowMs);
    if (batch) batch.signals.push(signal);
    else batches.push({businessId,openedAt,signals:[signal]});
  }
  return batches.filter(b=>b.signals.length);
}

type ActiveSignal = Pick<IncidentSignal,"kind"|"lastSeenAt"|"failures"|"uncertain"|"reopenCount"> & Partial<Pick<IncidentSignal,"detail"|"severity"|"endpoints">>;
export function signalUpdate(old:ActiveSignal,next:Observation|undefined,missing:boolean,at:Date) {
  if (!next && old.kind==="traffic" && missing) return old.uncertain ? null : {uncertain:true};
  // A fact can be fixed and reopened between two polls without ever appearing inactive.
  if (!next || next.reopenCount!==old.reopenCount) return {endedAt:at,uncertain:false};
  if(next.kind==="gateway" && (old.kind!==next.kind || old.detail!==next.detail ||
      old.severity!==next.severity || old.endpoints?.[0]!==next.endpoints[0] || next.lastSeenAt>old.lastSeenAt)){
    return {kind:next.kind,title:next.title,detail:next.detail,severity:next.severity,endpoints:next.endpoints,
      lastSeenAt:next.lastSeenAt,observedAt:next.lastSeenAt,uncertain:false};
  }
  if (next.lastSeenAt<=old.lastSeenAt && !old.uncertain) {
    // Dismissing one record or merging late evidence can change a group without a newer timestamp.
    if ((old.kind==="external"||old.kind==="risk") && (old.detail!==next.detail||old.severity!==next.severity))
      return {detail:next.detail,severity:next.severity,...(old.kind==="external"&&{title:next.title})};
    return null;
  }
  const update = {lastSeenAt:next.lastSeenAt,uncertain:false};
  if (old.kind==="traffic" && (old.failures??0)>=(next.failures??0)) return update;
  return {...update,observedAt:next.lastSeenAt,detail:next.detail,severity:next.severity,
    requests:next.requests,known:next.known,failures:next.failures,endpoints:next.endpoints};
}

const levels = ["critical","high","medium","low"];
type Evidence = Pick<IncidentSignal,"kind"|"resource"|"endpoints"|"severity"|"requests"|"known"|"failures">;
export function summarize(signals:Evidence[]) {
  // Rolling windows overlap. Show the busiest failure window instead of adding its requests again.
  const peak = signals.filter(s=>s.kind==="traffic").sort((a,b)=>(b.failures??0)-(a.failures??0))[0];
  return {
    kinds:[...new Set(signals.map(s=>s.kind))],
    resources:new Set(signals.map(s=>s.resource).filter(Boolean)).size,
    endpoints:new Set(signals.flatMap(s=>s.endpoints)).size,
    severity:levels.find(level=>signals.some(s=>s.severity===level))??"low",
    requests:peak?.requests??null,known:peak?.known??null,failures:peak?.failures??null,
  };
}

type Serialized<T> = { [K in keyof T]: T[K] extends Date ? string : T[K] extends Date|null ? string|null : T[K] };
export type RiskReview = {
  title:string; status:string; severity:string; code:string; canOpen:boolean;
  reason?:string; reviewedAt?:string; occurrenceCount?:number;
};
export type ReviewedSignal = IncidentSignal & {review?:RiskReview};
export type IncidentRow = Serialized<Incident> & ReturnType<typeof summarize> & { count:number; activeCount:number; uncertain:boolean; closureHint:boolean; riskProgress?:{total:number;resolved:number;observing:number;unknown:number} };
export type IncidentDetail = IncidentRow & {
  wecom?:{configured:boolean;link:boolean};
  allowed:string[];
  members:{username:string;role:string}[];
  activities:(Serialized<Pick<IncidentActivity,"id"|"at"|"actor"|"action"|"body"|"delivery">> & {emails:{delivery:string}[]})[];
  diagnosis:Awaited<ReturnType<typeof import("./incident-diagnosis").incidentDiagnosis>>; signals:Serialized<ReviewedSignal>[]; related:Pick<Incident,"id"|"businessName">[] };
export type IncidentPage = { rows:IncidentRow[]; page:number; total:number };
