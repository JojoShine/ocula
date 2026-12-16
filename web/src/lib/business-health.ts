import type { Business, Resource } from "./business";

export const windowMs = 5 * 60_000;
export const windowCount = 12;
export const thresholds = { known:50, failures:5, rate:5, increase:2 };

export type HealthEndpoint = {
  businessId:string; host:string; observedPort:number; method:string; normalizedPath:string;
};
type Counts = { requests:number; known:number; failures:number };
export type VisitBucket = Counts & { endpointId:string; index:number };
type FailingPath = Pick<HealthEndpoint,"host"|"observedPort"|"method"|"normalizedPath"> & Pick<Counts,"known"|"failures">;
const states = ["5xx 异常","资源异常","待处置风险","数据不足","监控正常"] as const;
export type HealthState = typeof states[number];
const importance = ["核心","重要","一般"];

function errorRate(c:Counts) {
  return c.known ? c.failures * 100 / c.known : null;
}

export function abnormal(c:Omit<Counts,"requests">, previous?:Omit<Counts,"requests">) {
  if (c.known < thresholds.known || c.failures < thresholds.failures) return false;
  if (100*c.failures >= thresholds.rate*c.known) return true;
  // Compare counts before rounding the two displayed percentages.
  return !!previous && previous.known >= thresholds.known &&
    100*(c.failures*previous.known - previous.failures*c.known) >= thresholds.increase*c.known*previous.known;
}

export function aggregateTraffic<T extends {id:string}>(systems:T[], endpoints:Map<string,HealthEndpoint>, visits:VisitBucket[]) {
  const totals = new Map(systems.map(s=>[s.id,{
    system:s,
    windows:Array.from({length:windowCount},()=>({requests:0,known:0,failures:0})),
    paths:[] as FailingPath[],
  }]));
  for (const {endpointId,index,requests,known,failures} of visits) {
    const endpoint = endpoints.get(endpointId);
    if (!endpoint) continue;
    const group = totals.get(endpoint.businessId);
    if (!group) continue;
    const bucket = group.windows[index];
    bucket.requests+=requests;
    bucket.known+=known;
    bucket.failures+=failures;
    if (index===0 && failures) {
      const {host,observedPort,method,normalizedPath} = endpoint;
      group.paths.push({host,observedPort,method,normalizedPath,known,failures});
    }
  }
  return Array.from(totals.values(),({system:s,windows,paths})=>{
    const current = windows[0];
    let abnormalWindows = 0;
    while (abnormalWindows < windows.length && abnormal(windows[abnormalWindows],windows[abnormalWindows+1])) abnormalWindows++;
    return {system:s,windows,current:{...current,rate:errorRate(current)},previousRate:errorRate(windows[1]),abnormalWindows,paths};
  });
}

export function businessHealth(systems:Business[], resources:Resource[], endpoints:Map<string,HealthEndpoint>, visits:VisitBucket[]) {
  const checks = new Map(resources.filter(r=>!r.paused && ["HTTP","HTTPS"].includes(r.type)).map(r=>[r.key,r.successMs??0]));
  return aggregateTraffic(systems,endpoints,visits).map(({system:s,current,previousRate,abnormalWindows,paths})=>{
    const state:HealthState = abnormalWindows ? "5xx 异常" : s.state==="资源异常" ? "资源异常" :
      s.risks ? "待处置风险" : current.known<thresholds.known || s.state!=="监控正常" ? "数据不足" : "监控正常";
    return {
      id:s.id,name:s.name,importance:s.importance,environment:s.environment,owner:s.owner,apis:s.apis,
      alerts:s.alerts,risks:s.risks,resourceState:s.state,state,
      availability:s.total ? 100*s.success/s.total : null,
      checkMs:s.success ? Math.round(s.resources.reduce((sum,k)=>sum+(checks.get(k)??0),0)/s.success) : null,
      current,previousRate,abnormalWindows,
      paths:paths.sort((a,b)=>b.failures-a.failures).slice(0,5),
    };
  }).sort((a,b)=>states.indexOf(a.state)-states.indexOf(b.state) ||
    importance.indexOf(a.importance)-importance.indexOf(b.importance) ||
    b.current.failures-a.current.failures || b.alerts-a.alerts || b.risks-a.risks);
}

export type BusinessHealth = { at:number; systems:ReturnType<typeof businessHealth> };

export function summarizeTraffic(systems: BusinessHealth["systems"]) {
  const counts = { requests: 0, known: 0, failures: 0 };
  let apis = 0;
  for (const row of systems) {
    apis += row.apis;
    counts.requests += row.current.requests;
    counts.known += row.current.known;
    counts.failures += row.current.failures;
  }
  return { ...counts, apis, rate: errorRate(counts) };
}
