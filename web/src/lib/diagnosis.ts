import { z } from "zod";
import { thresholds, windowMs } from "./business-health";

export const changeKinds = {release:"版本发布",rollback:"版本回滚",config:"配置变更"};
const id = z.string().trim().min(1).max(100);
const version = z.string().trim().regex(/^[\w][\w.+:-]{0,79}$/);
const base = {businessId:id,at:z.string().datetime({offset:true})};
const count = z.number().int().min(0).max(100000000);
export const operation = z.discriminatedUnion("kind",[
  z.object({...base,kind:z.enum(["release","rollback","config"]),version,
    summary:z.string().trim().max(200).default("")}).strict(),
  z.object({...base,kind:z.literal("call"),callerId:id,version:version.or(z.literal("")).default(""),
    requests:count.min(1),failures:count,monitorIds:z.array(id).max(16).default([])}).strict(),
]).refine(d=>d.kind!=="call" || (d.callerId!==d.businessId && d.failures<=d.requests &&
  new Set(d.monitorIds).size===d.monitorIds.length));

type Volume = { requests:number; failures:number };
export type CallEdge = Volume & { callerId:string; businessId:string; monitorIds:string[] };
export function dependencies(links:CallEdge[],id:string) {
  function walk(reverse:boolean) {
    const graph = new Map<string,Set<string>>();
    for (const l of links) {
      const from = reverse?l.businessId:l.callerId;
      const next = graph.get(from)??new Set<string>();
      next.add(reverse?l.callerId:l.businessId);
      graph.set(from,next);
    }
    const visited = new Set([id]);
    for (const key of visited) for (const other of graph.get(key)??[]) visited.add(other);
    visited.delete(id);
    return [...visited];
  }
  return {upstream:walk(true),downstream:walk(false)};
}

export function elevated(v:Volume) {
  return v.requests>=thresholds.known && v.failures>=thresholds.failures && v.failures*100>=thresholds.rate*v.requests;
}
type VersionSample = Volume & {version:string;callerId:string;source:string};
export function compareVersions(samples:VersionSample[],name:string) {
  return samples.some(current=>{
    if (current.version!==name || !elevated(current)) return false;
    const rest = samples.filter(s=>s.version && s.version!==name &&
      s.callerId===current.callerId && s.source===current.source);
    const n = rest.reduce((sum,s)=>sum+s.requests,0);
    const errors = rest.reduce((sum,s)=>sum+s.failures,0);
    return n>=thresholds.known && 100*(current.failures*n-errors*current.requests)>=thresholds.increase*n*current.requests;
  });
}

export type NetSample = {at:number;rx:number|null;tx:number|null;loss:boolean};
type LinkState = "检查异常"|"流量上升"|"未见明显变化"|"未知"|"波动";
export function networkSummary(samples:NetSample[],at:number) {
  const recent = samples.filter(s=>s.at<=at && s.at>at-windowMs);
  const prior = samples.filter(s=>s.at<=at-windowMs && s.at>at-2*windowMs);
  function average(rows:NetSample[],key:"rx"|"tx",end:number) {
    const valid = rows.filter(s=>s[key]!==null).sort((a,b)=>a.at-b.at);
    if (valid.length<3 || end-valid[valid.length-1].at>120000 ||
        valid[0].at>end-windowMs+120000 || valid.some((r,i)=>i>0 && r.at-valid[i-1].at>120000)) return null;
    return Math.round(valid.reduce((sum,s)=>sum+(s[key]??0),0)/valid.length);
  }
  const rx=average(recent,"rx",at),tx=average(recent,"tx",at);
  const beforeRx=average(prior,"rx",at-windowMs),beforeTx=average(prior,"tx",at-windowMs);
  const losses=recent.filter(r=>r.loss).length;
  const growth=(a:number|null,b:number|null)=>a!==null && b!==null && b>=3*a && b-a>=100000;
  const changed=(a:number,b:number)=>Math.abs(b-a)>=Math.max(a*.5,100000);
  const state:LinkState = losses>=2 ? "检查异常" :
    growth(beforeTx,tx)||growth(beforeRx,rx) ? "流量上升" :
    rx===null || tx===null || beforeTx===null || beforeRx===null ? "未知" :
    losses || changed(beforeTx,tx) || changed(beforeRx,rx) ? "波动" : "未见明显变化";
  return {state,rx,tx,beforeRx,beforeTx,losses,samples:recent.length};
}

export function recommendations(input:{
  network:{name:string;state:LinkState}[];version:string|null;changes:number;
  downstream:string[];busy:string[];security:boolean;traffic:boolean;sensitiveGrowth:boolean;
}) {
  const tips:string[]=[];
  const links=(state:LinkState)=>input.network.filter(r=>r.state===state).map(r=>r.name).join("、");
  if (links("检查异常")) tips.push("先核对 "+links("检查异常")+" 的连通性和采集状态，区分链路故障与检查失败。");
  if (input.downstream.length) tips.push("下游 "+input.downstream.join("、")+" 同期调用错误率偏高，核查其服务日志和依赖。");
  if (input.busy.length) tips.push(input.busy.join("、")+" 存在资源告警，请核对主机负载与失败时间。");
  if (input.version) tips.push("优先核查版本 "+input.version+"，发布后该版本的 5xx 占比高于同期其他版本。请对照发布差异和错误日志。");
  else if (input.changes) tips.push("存在邻近变更，版本样本不足或未显示明显差异。请核对变更范围与异常接口。");
  if (links("流量上升")) tips.push(links("流量上升")+" 的网卡流量升高。对比响应字节数和其他共用业务，核实流量来源。");
  if (input.security || input.sensitiveGrowth) tips.push("核对敏感读取主体、授权范围及风险事实中的证据，命中量不能确定泄露规模。");
  if (input.traffic && !tips.length) tips.push("先核查 5xx 集中的接口及服务日志，现有证据不足以定位原因。");
  if (!input.network.length || links("未知")) tips.push("网络观测不完整，补充主机或接口采样后再判断链路状态。");
  if (!tips.length) tips.push("查看时间线中的原始检查和告警，当前证据不足以定位原因。");
  return tips;
}
