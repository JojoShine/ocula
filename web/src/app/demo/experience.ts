import {factCategory, HEADER_RULE, WEAK_RULE, type CategoryCounts} from "@/lib/risk-review";
import type {NavTabId} from "@/lib/ui-types";
import {agentFor, agents, demoSecurity, findings, health, inventory, services} from "./samples";

export const tabs = [
  "health","inbox","incidents","attack-attempts","alerts","businesses","topology","assets","field-review",
  "devices","monitors","network","scans","facts","external-alerts","ip-guard","attack-events","behavior","east-west","observations",
  "agents","collectors","engines","graph","baselines","members",
] as const satisfies readonly NavTabId[];

export function go(tab:NavTabId, id="") {
  window.location.hash=tab+(id?"/"+encodeURIComponent(id):"");
}

export function routeFromHash(hash:string) {
  const [name,key]=hash.slice(1).split("/");
  const tab=tabs.find(t=>t===name)??"health";
  const id=key && /^[a-z0-9_-]{1,50}$/i.test(key)?key:"";
  return {tab,id};
}

type Disposition="open"|"confirmed"|"observing"|"fixed"|"false_positive";
type Stage="pending"|"working"|"watching"|"closed";
export interface DemoState {
  decisions:Record<string,Disposition>;
  stages:Record<string,Stage>;
  teams:Record<string,string>;
  flags:Record<string,boolean>;
  log:{target:string;message:string}[];
}

export const initial:DemoState={
  decisions:{support:"confirmed",catalog:"observing",payments:"observing"},
  stages:{orders:"working",members:"pending",support:"watching"},
  teams:{},flags:{},log:[],
};

export type Change=(target:string,message:string,patch:Partial<Omit<DemoState,"log">>)=>void;
export type Props={state:DemoState;change:Change;id:string};

const [orders,members,catalog,payments,delivery,support]=services;
const [bulk,surge]=findings;
const examples=[
  {service:support,code:"DEBUG_RESPONSE",name:"工单响应暴露调试信息",severity:"high",score:88,
    reason:"普通用户收到包含内部调用栈的响应。已用测试账号核对，确认超出业务返回范围。",field:"$.debug.stack",
    response:{success:false,debug:{stack:["TicketService.find · line 82","RequestRouter.dispatch · line 40"]}},
    remediation:"关闭生产调试模式，对外只返回错误编号。用普通账号复测异常分支。"},
  {service:orders,...surge.rule,reason:surge.reason+" 需核实是否来自正常重试。",score:surge.score,field:surge.field,
    response:{order:"DEMO-042",buyer:{email:surge.evidence},status:"处理中"}},
  {service:members,...bulk.rule,reason:bulk.reason+" 需核对导出审批和授权范围。",score:bulk.score,field:bulk.field,
    response:{total:bulk.count,contact:{phone:bulk.evidence}}},
  {service:delivery,code:HEADER_RULE,name:"响应头暴露版本信息",severity:"low",score:34,field:"Server",
    reason:"响应声明了服务组件版本，且未设置 X-Content-Type-Options。",response:{Server:"DemoGateway/2.4","Content-Type":"application/json"},
    remediation:"隐藏详细版本，在网关补充安全响应头并复查。"},
  {service:payments,code:WEAK_RULE,name:"弱口令尝试，业务登录失败",severity:"low",score:21,field:"$.success",
    reason:"HTTP 200，但业务响应明确拒绝登录，未签发会话。没有证据表明账号使用弱口令。",
    response:{success:false,message:"认证失败"},remediation:"核对认证审计和失败频率，检查登录限速与多因素认证策略。"},
  {service:catalog,code:"SQLI_ATTACK_DETECTED",name:"疑似 SQL 注入尝试",severity:"low",score:18,field:"query.q",
    reason:"网关识别到疑似注入特征并拦截请求，没有数据库执行成功的证据。",response:{message:"网关已拦截"},
    remediation:"对照网关与应用日志，核实请求是否到达上游。"},
];

export function risks(state:DemoState) {
  return examples.map(row=>{
    const id=row.service.id;
    const status=state.decisions[id]??"open";
    return {...row,id,status,category:factCategory(status,row.code),
      done:status==="fixed"||status==="false_positive",http:id==="catalog"?403:200};
  });
}
export type Risk=ReturnType<typeof risks>[number];

export function counts(rows:Risk[]) {
  const result:CategoryCounts={vulnerabilities:0,confirmed:0,potential:0,attack:0,data:0,hardening:0};
  for (const row of rows) if (!row.done) result[row.category]++;
  result.vulnerabilities=result.confirmed+result.potential;
  return result;
}

export const feeds=[
  {id:"crs",service:catalog,source:"OWASP CRS",code:"942100",name:"疑似 SQL 注入探测",ip:"192.0.2.17",hits:9,
    evidence:"查询参数命中注入特征，网关返回 403。已拦截，未证实影响。"},
  {id:"probe",service:delivery,source:"CrowdSec",code:"crowdsecurity/http-probing",name:"低频网站路径探测",ip:"198.51.100.28",hits:3,
    evidence:"同一来源间歇请求不存在的路径，均返回 404。保留观察，频率升高时再核对。"},
  {id:"ids",service:payments,source:"Suricata",code:"DEMO-2104",name:"登录接口异常访问频率",ip:"203.0.113.41",hits:12,
    evidence:"短时间内重复登录失败。核实来源是否为共享出口，结合认证日志判断。"},
];

export function incidents(state:DemoState) {
  const records=risks(state);
  const linked=feeds.filter(f=>state.flags["linked_"+f.id]).map(f=>f.service);
  return [orders,members,support,...linked].map(s=>{
    const risk=records.find(r=>r.id===s.id)!;
    const source=feeds.find(f=>f.service===s);
    const stage=source && state.flags["ignored_"+source.id]?"closed":state.stages[s.id]??"pending";
    return {id:s.id,service:s,risk,businessName:s.name,importance:s.importance,stage,
      title:s===orders?"订单查询 5xx 错误率升高":risk.name,
      assignee:stage==="pending"?null:state.flags["claimed_"+s.id]?"演示访客":s.owner,
      severity:s===orders?"high":risk.severity,uncertain:false,
      openedAt:new Date(Date.now()-600000).toISOString(),endedAt:stage==="watching"?new Date(Date.now()-60000).toISOString():null};
  });
}

export function brief(state:DemoState) {
  const tasks=incidents(state).filter(t=>t.stage!=="closed");
  const categories=counts(risks(state));
  return {...demoSecurity(),categories,risks:categories.vulnerabilities,confirmed:categories.confirmed,tasks,total:tasks.length,
    pendingExternal:feeds.filter(f=>f.id!=="probe"&&!state.flags["ignored_"+f.id]&&!state.flags["linked_"+f.id]).length,
    unlinked:0,newApis:1};
}

export const messages=[
  {id:"orders",name:"订单中心错误率超过 5%",text:"近 5 分钟出现 213 次服务端错误。"},
  {id:"members",name:"会员导出待认领",text:"请核对本次导出的授权记录。"},
  {id:"support",name:"工单服务进入恢复观察",text:"请完成异常响应复测。"},
];

export const nodes=agents.map((agent,index)=>({...agent,id:"node-"+index,ip:"192.0.2."+(20+index),
  cpu:[64,28,19][index],memory:[73,45,32][index],latency:[12,8,17][index]}));
export function nodeFor(id:string) {
  return nodes[agentFor(services.find(s=>s.id===id)?.name??"未知")]??nodes[0];
}

export function coverage(state:DemoState) {
  const active=new Set(risks(state).filter(r=>!r.done && r.category!=="attack").map(r=>r.id));
  return {
    health:{...health,systems:health.systems.map(s=>({...s,risks:Number(active.has(s.id))}))},
    inventory:{...inventory,systems:inventory.systems.map(s=>({...s,risks:Number(active.has(s.id))})),
      apiGroups:inventory.apiGroups.map(g=>({...g,risks:Number(active.has(g.businessId))}))},
  };
}
