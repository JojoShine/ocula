import { suggestCheck } from "./business-setup";
import { buildPaginationMeta } from "./pagination";
import type { Business, Resource } from "./business";

export const windowMs = 5 * 60_000;
export const windowCount = 12;
export const thresholds = { known:50, failures:5, rate:5, increase:2 };

export type HealthEndpoint = {
  observed?:string[]|null; routed?:string[]|null;
  businessId:string; host:string; observedPort:number; method:string; normalizedPath:string;
};
type Counts = { requests:number; known:number; failures:number };
type ResponseStats = {success:number;redirect:number;clientErrors:number;bytes:number;sensitive:number};
export type VisitBucket = Counts & Partial<ResponseStats> & { endpointId:string; index:number };
type FailingPath = Pick<HealthEndpoint,"host"|"observedPort"|"method"|"normalizedPath"> & Pick<Counts,"known"|"failures">;
export type HealthState = "业务故障" | "运行异常" | "监控不完整" | "业务空闲" | "运行正常";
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
  const linked = new Map(resources.map(r => [r.key, r]));
  return aggregateTraffic(systems,endpoints,visits).map(({system:s,current,previousRate,abnormalWindows,paths})=>{
    const resources = s.resources.map(key=>linked.get(key));
    const web = resources.filter((r):r is Resource=>!!r && !r.paused && ["HTTP","HTTPS"].includes(r.type));
    const down = web.length > 0 && web.every(r=>r.state==="异常" && r.confirmedDown);
    const collectors = s.collectors??[];
    const unhealthy = collectors.filter(c=>c.state!=="正常");
    const active = web.some(r=>r.state==="正常");
    const passive = s.apis>0 && collectors.length>0 && !unhealthy.length;
    const reasons: string[] = [];
    if (down) reasons.push("全部启用的 HTTP(S) 检查均连续失败至少 3 次");
    else if (s.state==="资源异常") reasons.push("关联资源异常或存在未恢复的告警");
    if (abnormalWindows) reasons.push("近 5 分钟 5xx 错误率异常");
    for (const c of unhealthy) reasons.push(c.name+" · "+c.reason);
    if (s.state==="监控不完整") {
      const gaps = new Set(resources.filter(r=>!(r?.paused && ["HTTP","HTTPS"].includes(r.type))).map(r=>r?.state ?? "不可用"));
      for (const gap of gaps) if (gap !== "正常") reasons.push("关联资源" + gap);
    }
    if (!s.apis) reasons.push("未关联 API，无法判断访问量");
    // A fresh response is evidence of activity. Silence needs a verified collection path.
    const observed = current.requests ? current.known>current.failures : passive;
    if (!down && !abnormalWindows && s.state!=="资源异常" && !active && !observed && !unhealthy.length) {
      if (current.requests) reasons.push(current.known ? "仅观测到 5xx，样本不足以判定异常" : "缺少有效响应状态码");
      else if (s.apis) reasons.push("未匹配到有效的流量采集节点");
      if (!web.length) reasons.push("未启用 HTTP(S) 检查");
    }
    const state:HealthState = down ? "业务故障"
      : abnormalWindows || s.state==="资源异常" ? "运行异常"
      : s.state==="监控不完整" || unhealthy.length || (!active && !observed) ? "监控不完整"
      : passive && !current.requests ? "业务空闲" : "运行正常";
    if (state==="业务空闲") reasons.push("采集链路正常，近 5 分钟未观测到已关联 API 请求");
    return {
      reasons,collectors,activeChecks:web.length,passive,needsCheck:!web.length,checkSuggestion:web.length ? null : suggestCheck(s.accessUrl,s.rules),
      id:s.id,name:s.name,importance:s.importance,environment:s.environment,owner:s.owner,apis:s.apis,
      alerts:s.alerts,risks:s.risks,resourceState:s.state,state,
      availability:s.total ? 100*s.success/s.total : null,
      checkMs:s.success ? Math.round(web.reduce((sum,r)=>sum+(r.successMs??0),0)/s.success) : null,
      current,previousRate,abnormalWindows,
      paths:paths.sort((a,b)=>b.failures-a.failures).slice(0,5),
    };
  }).sort((a,b)=>priority(a)-priority(b) ||
    importance.indexOf(a.importance)-importance.indexOf(b.importance) ||
    b.current.failures-a.current.failures || b.alerts-a.alerts || b.risks-a.risks);
}

function priority(row:{state:HealthState;risks:number;abnormalWindows:number}) {
  if (row.state==="业务故障") return 0;
  if (row.abnormalWindows) return 1;
  if (row.state==="运行异常") return 2;
  if (row.risks) return 3;
  if (row.state==="监控不完整") return 4;
  return row.state==="业务空闲" ? 5 : 6;
}

export type BusinessHealth = { at:number; systems:ReturnType<typeof businessHealth>; trend?:(Counts & ResponseStats)[]; agents?:{healthy:number;total:number} };

// Visit buckets count backwards from the snapshot. The chart reads oldest first.
export function hourlyTraffic(endpoints:Map<string,HealthEndpoint>, visits:VisitBucket[]) {
  const minutes = windowMs / 60000;
  const trend = Array.from({length:windowCount * minutes},()=>({requests:0,known:0,failures:0,success:0,redirect:0,clientErrors:0,bytes:0,sensitive:0}));
  const windows = new Map<string,VisitBucket>();
  for (const visit of visits) {
    if (!endpoints.has(visit.endpointId)) continue;
    const minute = trend[trend.length - 1 - visit.index];
    if (!minute) continue;
    minute.success+=visit.success??0;
    minute.redirect+=visit.redirect??0;
    minute.clientErrors+=visit.clientErrors??0;
    minute.bytes+=visit.bytes??0;
    minute.sensitive+=visit.sensitive??0;
    const index = Math.floor(visit.index / minutes);
    const key = index + ":" + visit.endpointId;
    const bucket = windows.get(key) ?? {endpointId:visit.endpointId,index,requests:0,known:0,failures:0};
    for (const target of [minute,bucket]) {
      target.requests += visit.requests;
      target.known += visit.known;
      target.failures += visit.failures;
    }
    windows.set(key,bucket);
  }
  return {trend,windows:Array.from(windows.values())};
}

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


export function healthPage(snapshot: BusinessHealth, page: number, size: number, filter: string, search: string) {
  const counts = { "全部业务": snapshot.systems.length, "需处理": 0, "业务故障":0, "运行异常":0, "监控不完整":0, "业务空闲":0, "运行正常":0 };
  const matches = snapshot.systems.filter(row => {
    const urgent = row.state==="业务故障" || row.state==="运行异常" || row.risks>0;
    counts[row.state]++;
    if (urgent) counts["需处理"]++;
    return (filter === "全部业务" || filter === row.state || (filter==="需处理" && urgent)) &&
      (!search || (row.name + " " + row.owner).toLowerCase().includes(search));
  });
  const pagination = buildPaginationMeta(matches.length, page, size);
  const start = (pagination.page - 1) * size;
  return {
    at: snapshot.at, counts, pagination,
    coverage: {
      active:snapshot.systems.filter(s=>s.activeChecks>0).length,
      passive:snapshot.systems.filter(s=>s.passive).length,
    },
    traffic: summarizeTraffic(snapshot.systems),
    trend: snapshot.trend ?? [],
    agents: snapshot.agents,
    errors: snapshot.systems.filter(s=>s.current.failures>0)
      .sort((a,b)=>b.current.failures-a.current.failures).slice(0,5)
      .map(({id,name,current})=>({id,name,failures:current.failures})),
    affected: snapshot.systems.filter(s=>s.risks>0).length,
    risks: snapshot.systems.reduce((n,s)=>n+s.risks,0),
    top: snapshot.systems.filter(s=>s.current.requests>0)
      .sort((a,b)=>b.current.requests-a.current.requests).slice(0,5)
      .map(({id,name,current})=>({id,name,requests:current.requests})),
    systems: matches.slice(start, start + size),
  };
}

export type HealthPage = ReturnType<typeof healthPage>;
