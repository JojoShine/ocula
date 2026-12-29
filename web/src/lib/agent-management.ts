import { z } from "zod";
import { moduleStatus } from "./agent-policy";
import type { AgentNodeDTO } from "./ui-types";

export const windowsRelease="0.6.1";

export function versionState(installed?:string|null,release?:string|null) {
  const parts=(v?:string|null)=>v && /^v?\d{1,8}\.\d{1,8}\.\d{1,8}$/.test(v)?v.replace(/^v/,"").split(".").map(Number):null;
  const current=parts(installed),target=parts(release);
  if (!current || !target) return "版本未知";
  for (let i=0;i<3;i++) {
    if (current[i]<target[i]) return "可升级";
    if (current[i]>target[i]) return "高于安装包";
  }
  return "已是当前版本";
}

const count=z.number().int().nonnegative().safe();
export const flowWatch=z.object({since:count,last:count.optional(),error:z.enum(["invalid","expired","clock"]).optional()});
const flowErrors={invalid:"网络会话批次校验失败",expired:"网络会话批次已过期",clock:"网络会话时间超前，请检查节点时钟"};
const counters=z.object({queued:count,sentEvents:count,droppedCount:count,failedBatches:count,uptimeSec:count});
export function heartbeatStats(stats:Record<string,unknown>,previous:unknown,at:number) {
  const current=counters.safeParse(stats);
  const prior=counters.safeParse(previous);
  const before=current.success && prior.success && current.data.uptimeSec>=prior.data.uptimeSec &&
    current.data.sentEvents>=prior.data.sentEvents?prior.data:null;
  const recentLoss=current.success && (current.data.droppedCount>(before?.droppedCount??0) ||
    current.data.failedBatches>(before?.failedBatches??0));
  return {...stats,statsReceivedAt:at,recentLoss};
}

const logStates:Record<string,string>={waiting_file:"等待日志文件",waiting_source:"待配置日志源",starting:"正在启动",retrying:"日志发送重试",error:"日志采集失败"};
export function collectionHealth(agent:Pick<AgentNodeDTO,"status"|"online"|"statsJson"|"mode">,now=Date.now()) {
  const raw=agent.statsJson;
  const parsed=counters.safeParse(raw);
  const stats=parsed.success?parsed.data:null;
  const result=(state:string,reason:string)=>({state,reason,stats});
  if (agent.status!=="active") return result("已吊销","已停止接收数据");
  if (!agent.online) return result("离线","未收到近期心跳或上报");
  const at=raw?.statsReceivedAt;
  if (!stats || typeof at!=="number" || at>now || now-at>120000) return result("数据不足","等待有效采集计数");
  if (agent.mode==="unified") {
    const status=moduleStatus.safeParse(raw?.modules).data;
    if (!status) return result("数据不足","等待采集模块状态");
    const {applied,networkState}=status;
    if (applied.network && networkState==="error") return result("需关注","旁路采集失败，正在重试");
    if (applied.network && raw?.flowActive===true) {
      const watch=flowWatch.safeParse(raw.flowWatch).data;
      if(watch?.error)return result("需关注",flowErrors[watch.error]);
      if(watch && now-(watch.last??watch.since)>180000)return result("需关注","心跳正常，网络会话已超过 3 分钟未更新");
    }
    if (raw?.recentLoss) return result("需关注","发现丢弃或批次失败");
    const logs=z.object({state:z.string(),confirmedLines:count}).safeParse(raw?.logCollection).data;
    if (applied.logs && !logs) return result("数据不足","等待日志模块状态");
    if (applied.logs && logs && !["collecting","waiting_source"].includes(logs.state))
      return result("需关注", logStates[logs.state]??"部分日志源异常");
    if (applied.host && !raw?.host) return result("需关注","未收到主机指标");
    if (!Object.values(applied).some(Boolean)) return result("已暂停","所有模块均已关闭");
    if (applied.network && networkState!=="running") return result("启动中","旁路采集正在启动");
    if (applied.logs && logs?.state==="waiting_source") return result("待确认","尚未选择日志源");
    return result("正常",applied.logs && logs ? "已确认 "+logs.confirmedLines+" 行" : "采集模块已运行");
  }
  if (agent.mode==="logs") {
    const log=z.object({state:z.string(),confirmedLines:count.optional()}).safeParse(raw?.logCollection);
    if (!log.success) return result("数据不足","等待日志源状态");
    if (log.data.state!=="collecting") return result("需关注",logStates[log.data.state]??"日志源未正常采集");
    return result("正常","已确认 "+(log.data.confirmedLines??0)+" 行");
  }
  if (raw?.recentLoss) return result("需关注","发现丢弃或批次失败");
  if (stats.queued>0) return result("待发送",stats.queued+" 条排队中");
  if (!stats.sentEvents) return result("暂无流量","本次启动后未发送事件");
  return result("正常","采集计数已更新");
}

export const agentFilters=["全部节点","在线","离线","需关注","可升级","已吊销"];

export function nodeStatus(agent: Pick<AgentNodeDTO, "mode"|"version"|"online"|"status"|"statsJson"|"collectionPolicy">, release: string|null, now: number) {
  const health=collectionHealth(agent,now);
  const applied=moduleStatus.safeParse(agent.statsJson?.modules).data?.applied;
  const win=agent.statsJson?.platform==="windows";
  const policy=agent.collectionPolicy;
  if (agent.mode==="unified" && agent.online && agent.status==="active" && policy && applied &&
      (policy.host!==applied.host || win && !!policy.windowsInventory!==!!applied.windowsInventory || !!policy.security!==!!applied.security || !!policy.nginxErrors!==!!applied.nginxErrors || !!policy.dockerLogs!==!!applied.dockerLogs || (!win || agent.statsJson?.logSources===true) && (policy.logs!==applied.logs || policy.discovery!==applied.discovery) || policy.network!==applied.network)) {
    health.state="等待同步";
    health.reason="等待下一次心跳确认";
  }
  const active=agent.status==="active";
  const version=win?versionState(agent.version?.replace(/^win-/,""),windowsRelease):versionState(agent.version,release);
  const managed=active && agent.mode!=="replay";
  const tags=[agentFilters[0],active?agent.online?"在线":"离线":"已吊销"];
  if (["需关注","数据不足","待确认"].includes(health.state)) tags.push("需关注");
  if (managed && version==="可升级") tags.push("可升级");
  return {health,version,managed,tags};
}

export type NodeQuery = { filter: string; query: string; page: number; size: number };
export type NodeSummary = { counts: Record<string, number>; changes: number; at: number; page: number; total: number };
