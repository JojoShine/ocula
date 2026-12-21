import { ruleTopic,type Topic } from "./passive-topics";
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

const guidance:Record<Topic,string>={
  diagnostic:"核对错误响应是否包含内部路径、数据库信息或框架调试细节。对外返回通用错误信息，详细异常只写入受控日志。",
  disclosure:"核对敏感读取主体、授权范围和实际返回字段，结合去重结果判断影响范围。命中量不能确定泄露规模。",
  access:"核对请求身份、资源归属及服务端授权结果。仅凭响应成功无法确认越权。",
  secret:"核对凭据类型、传输链路和暴露范围，区分正常签发与意外泄露。确认泄露后吊销并轮换受影响凭据。",
  injection:"对照请求、拦截结果和响应证据，核实可疑输入是否实际执行，区分攻击尝试与已造成的影响。",
  file:"核对文件访问权限、目标路径和实际返回内容，确认是否读取到授权目录之外的文件。",
  behavior:"按访问主体核对请求频次、历史基线与业务计划，排除正常批处理和重试。",
};
export function riskGuidance(codes:string[]) {
  return [...new Set(codes.map(code=>{
    if(code==="STACK_TRACE_LEAK")return "核对响应是否包含调用栈帧、源码路径或行号。仅出现 Spring 默认错误页标题或 HTTP 405，不能确认堆栈泄露。";
    if(code.startsWith("EXT_FEED_"))return "按来源、规则编号和时间回查第三方告警，核对目标、拦截结果及实际影响。";
    const topic=ruleTopic(code);
    return topic?guidance[topic]:"对照命中规则和原始证据核实影响，确认最新研判与本次事件对应。";
  }))];
}

export function recommendations(input:{
  network:{name:string;state:LinkState}[];version:string|null;changes:number;
  downstream:string[];busy:string[];riskCodes:string[];traffic:boolean;sensitiveGrowth:boolean;
}) {
  const tips=riskGuidance(input.riskCodes);
  const links=(state:LinkState)=>input.network.filter(r=>r.state===state).map(r=>r.name).join("、");
  if (links("检查异常")) tips.push("先核对 "+links("检查异常")+" 的连通性和采集状态，区分链路故障与检查失败。");
  if (input.downstream.length) tips.push("下游 "+input.downstream.join("、")+" 同期调用错误率偏高，核查其服务日志和依赖。");
  if (input.busy.length) tips.push(input.busy.join("、")+" 存在资源告警，请核对主机负载与失败时间。");
  if (input.version) tips.push("优先核查版本 "+input.version+"，发布后该版本的 5xx 占比高于同期其他版本。请对照发布差异和错误日志。");
  else if (input.changes) tips.push("存在邻近变更，版本样本不足或未显示明显差异。请核对变更范围与异常接口。");
  if (links("流量上升")) tips.push(links("流量上升")+" 的网卡流量升高。对比响应字节数和其他共用业务，核实流量来源。");
  if (input.sensitiveGrowth && !tips.includes(guidance.disclosure)) tips.push("同期高敏响应命中量上升。"+guidance.disclosure);
  if (input.traffic && !tips.length) tips.push("先核查 5xx 集中的接口及服务日志，现有证据不足以定位原因。");
  if ((!input.riskCodes.length || input.traffic || input.busy.length) && (!input.network.length || links("未知"))) tips.push("网络观测不完整，补充主机或接口采样后再判断链路状态。");
  if (!tips.length) tips.push("查看时间线中的原始检查和告警，当前证据不足以定位原因。");
  return tips;
}
