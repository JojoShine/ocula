import type { Risk } from "./experience";
import type { BehaviorSample } from "@/components/BehaviorTab";
import type { Report } from "@/components/NetworkTab";
import { BEHAVIOR_RULES, DAY } from "@/lib/behavior-rules";
import type { Inventory } from "@/lib/business";
import { businessHealth } from "@/lib/business-health";
import { parsePaginationParams } from "@/lib/pagination";
import type { GraphResponse, OverviewResponse, PriorityFactItem } from "@/lib/ui-types";

export const services = [
  {id:"orders", name:"订单中心", owner:"交易组", path:"/v2/orders/{id}", requests:2840, failures:213, ms:652},
  {id:"members", name:"会员中心", owner:"用户组", path:"/v1/members/export", requests:968, failures:0, ms:128},
  {id:"catalog", name:"商品目录", owner:"商品组", path:"/v2/items", requests:5382, failures:0, ms:42},
  {id:"payments", name:"支付网关", owner:"交易组", path:"/v1/auth/login", requests:1740, failures:0, ms:96},
  {id:"delivery", name:"物流跟踪", owner:"履约组", path:"/v1/shipments/{id}", requests:735, failures:0, ms:73},
  {id:"support", name:"客服工单", owner:"服务组", path:"/v1/tickets", requests:35, failures:0, ms:188},
].map((s,i)=>({...s, host:s.id+".example.com", method:i===1||i===3?"POST":"GET",
  risks:i<2?1:0, shadow:i===1, importance:i===0||i===3?"核心":i<5?"重要":"一般"}));

export const agents = [
  {name:"edge-east", mode:"mirror", source:"网关流量镜像", scope:"订单中心、支付网关", rate:"916 请求 / 分钟"},
  {name:"api-west", mode:"sniff", source:"应用网卡 · eth0", scope:"会员中心、商品目录", rate:"1,270 请求 / 分钟"},
  {name:"gateway-logs", mode:"logs", source:"Nginx 访问日志", scope:"物流跟踪、客服工单", rate:"154 请求 / 分钟"},
];

export function agentFor(name:string) {
  return agents.findIndex(agent=>agent.scope.includes(name));
}

export const inventory: Inventory = {
  systems:services.map(s=>({...s, collectors:[{key:"agent:"+agentFor(s.name),name:agents[agentFor(s.name)].name,source:agents[agentFor(s.name)].source,state:"正常",reason:"采集中"}], unit:s.owner, environment:"生产", apis:1, alerts:0, accessUrl:null,
    resources:[s.id], rules:[{host:s.host}], state:"正常", success:100, total:100})),
  resources:services.map(s=>({key:s.id,name:s.name+" · HTTPS",type:"HTTPS",host:s.host,
    state:"正常",alerts:0,total:100,success:100,successMs:s.ms*100})),
  apiGroups:services.map(s=>({businessId:s.id,host:s.host,port:443,count:1,risks:s.risks})),
  links:[
    {callerId:"orders",businessId:"payments",requests:32810,failures:8,monitorIds:[]},
    {callerId:"orders",businessId:"catalog",requests:46105,failures:0,monitorIds:[]},
    {callerId:"delivery",businessId:"orders",requests:4210,failures:308,monitorIds:[]},
  ],
  monitorHosts:[], unassigned:0, conflicts:0, rows:[], count:services.length, page:1, total:services.length,
};

const recentRequests = [1830,2174,2493,2064,1910,2080,2580,2220,2470,2350];
const recentErrors = [22,37,49,35,27,30,35,57,48,43];
export const health = {
  agents:{healthy:agents.length,total:agents.length},
  trend:Array.from({length:60},(_,i)=>{
    const requests=recentRequests[i-50] ?? Math.round(1510 + i*10 + 380*Math.sin(i/3) + 150*Math.cos(i*1.8)
      + 980*Math.exp(-(((i-17)/2)**2)) + 690*Math.exp(-(((i-40)/2)**2)));
    const failures=recentErrors[i-50] ?? 0;
    const redirect=Math.round(requests*.045);
    const clientErrors=Math.round(requests*(.03+.015*Math.sin(i*.5)));
    return {requests,known:requests,failures,redirect,clientErrors,success:requests-redirect-clientErrors-failures,
      bytes:requests*Math.round(3600+1300*Math.sin(i/4)),sensitive:Math.round(requests*(.011+.007*Math.cos(i/3)))};

  }),
  at:0, systems:businessHealth(inventory.systems, inventory.resources,
    new Map(services.map(s=>[s.id,{businessId:s.id,host:s.host,observedPort:443,method:s.method,normalizedPath:s.path}])),
    services.flatMap(s=>[s.failures,Math.floor(s.failures*.8),0].map((failures,index)=>({
      endpointId:s.id,index,requests:s.requests,known:s.requests,failures,
    })))),
};

for (const system of inventory.systems) {
  system.state = health.systems.find(row=>row.id===system.id)!.state;
}

export const findings = [
  {service:services[1], rule:BEHAVIOR_RULES[2], dataType:"cn_phone", label:"手机号", field:"contact.phone",
    reason:"5 分钟内同一主体读取了 168 个不同的手机号。", evidence:"138****0042", count:168, score:94},
  {service:services[0], rule:BEHAVIOR_RULES[0], dataType:"email", label:"电子邮箱", field:"buyer.email",
    reason:"5 分钟内请求 2,840 次，达到同期中位数 355 次的 8 倍。", evidence:"a***@example.com", count:12, score:78},
];

export function demoSecurity() {
  const start=Date.now()-DAY;
  const attackHours=[2,4,7,3,0,1,1,5,11,8,4,3,7,15,18,8,6,5,9,14,24,12,7,5].map((n,i)=>{
    const blocked=Math.round(n*(.45+.27*Math.sin(i)));
    return {at:start+i*3600000,attempts:n-blocked,blocked,impacts:0};
  });
  return {attackHours,attacks:attackHours.reduce((sum,h)=>sum+h.attempts+h.blocked,0),
    blocked:attackHours.reduce((sum,h)=>sum+h.blocked,0),impacts:0,risks:findings.length,urgent:1};
}

export function overview(rows:Risk[]): OverviewResponse {
  const active=rows.filter(r=>!r.done && r.category!=="attack");
  const high=active.filter(r=>r.severity==="high").length;
  const confirmed=active.filter(r=>r.status==="confirmed").length;
  const now = Date.now();
  const kpi = {assetsTotal:services.length,shadowAssets:1,endpointsTotal:services.length,shadowEndpoints:1,
    openFactsTotal:active.length,criticalHighFacts:high,reopenedFacts:0,sensitiveFieldsTotal:2,onlineAgents:agents.length};
  const priorityFacts: PriorityFactItem[] = active.map(({service:s,name,code,severity,score,status})=>({
    id:s.id, assetId:s.id,endpointId:s.id,ruleId:code,title:s.name+" · "+name,
    severity,priorityScore:score,status,occurrenceCount:1,maxAffectedRecords:s.shadow?168:1,
    firstSeenAt:new Date(now-240000).toISOString(),lastSeenAt:new Date(now-60000).toISOString(),
    asset:{id:s.id,host:s.host,serviceName:s.name,environment:"production",exposure:"public",status:s.shadow?"shadow":"confirmed"},
    endpoint:{id:s.id,method:s.method,normalizedPath:s.path,observedPort:443,authType:"bearer",isShadow:s.shadow},
    rule:{id:code,name,code,severity,owaspApiTag:null,inTheWild:false},
  }));
  return {
    ...kpi,kpi,priorityFacts,
    sensitiveDistribution:findings.map(f=>({dataType:f.dataType,level:f.score>90?"L3":"L2",endpointCount:1,fieldCount:1,totalHits:f.count})),
    recentTrend:[2,1,4,3,1,2,2].map((newFacts,i)=>({date:new Date(now-(6-i)*DAY).toISOString().slice(0,10),newFacts,evidences:newFacts*4+i})),
    severityBreakdown:{critical:0,high,medium:active.filter(r=>r.severity==="medium").length,low:active.filter(r=>r.severity==="low").length},
    statusBreakdown:{open:active.length-confirmed,reopened:0,confirmed,fixed:rows.filter(r=>r.status==="fixed").length,false_positive:rows.filter(r=>r.status==="false_positive").length,accepted:0,observing:rows.filter(r=>r.status==="observing").length},
    authBreakdown:[{authType:"bearer",count:4},{authType:"apikey",count:2}],
    topRiskyAssets:priorityFacts.map(f=>({...f.asset,endpointCount:1,shadowEndpointCount:Number(f.endpoint.isShadow),
      openFactsCount:1,sensitiveFieldCount:1,maxPriority:f.priorityScore})),
    ruleHitBreakdown:priorityFacts.map(f=>({...f.rule,factCount:1,totalOccurrences:1})),
    governanceSummary:{expiringWhitelists:0,expiredWhitelists:0,driftedWhitelists:0,zombieWhitelists:0,
      observeRulesCount:0,observingFactsCount:0,overriddenRulesCount:0},
  };
}

export const graphSample = {
  assets:services.map(s=>({id:s.id,host:s.host,serviceName:s.name})),
  graph(q:URLSearchParams,rows?:Risk[]):GraphResponse {
    const graph:GraphResponse={nodes:[],edges:[]};
    for(const s of services){
      const f=findings.find(item=>item.service.id===s.id);
      const row=rows?.find(r=>r.id===s.id);
      const rule=row??f?.rule;
      const hidden=row?.done && q.get("status")==="active";
      if((q.has("assetId")&&q.get("assetId")!==s.id)||(q.has("severity")&&(hidden||q.get("severity")!==rule?.severity))
        ||(q.has("dataType")&&q.get("dataType")!==f?.dataType)||(q.has("shadowOnly")&&!s.shadow)) continue;
      const meta={rawId:s.id};
      const chain:GraphResponse["nodes"]=[
        {id:"asset:"+s.id,nodeType:"asset",label:s.name,subtitle:s.host,isShadow:s.shadow,meta},
        {id:"endpoint:"+s.id,nodeType:"endpoint",label:s.path,subtitle:s.method+" · HTTPS",isShadow:s.shadow,meta},
      ];
      if(f) chain.push(
        {id:"field:"+s.id,nodeType:"sensitive_field",label:f.label,subtitle:f.field,level:s.shadow?"L3":"L2",meta:{dataType:f.dataType}},
      );
      if(rule && !hidden) chain.push(
        {id:"fact:"+s.id,nodeType:"fact",label:rule.name,subtitle:row?.done?"已处置":row?.category==="attack"?"观察中":row?.status==="confirmed"?"已确认":"待处置",severity:rule.severity,meta},
        {id:"rule:"+s.id,nodeType:"rule",label:rule.code,subtitle:rule.name,meta:{code:rule.code}},
      );
      graph.nodes.push(...chain);
      chain.slice(1).forEach((node,i)=>graph.edges.push({id:node.id,source:chain[i].id,target:node.id,
        relation:node.nodeType==="endpoint"?"提供接口":node.nodeType==="sensitive_field"?"返回字段":node.nodeType==="fact"?"关联风险":"命中规则",weight:1}));
    }
    return graph;
  },
};

function series(s:typeof services[number],days:number,now:number) {
  const n=days===1?24:days===7?28:days;
  const step=DAY*days/n;
  const baseline=s.id==="orders"?355:s.requests;
  const trend=Array.from({length:n},(_,i)=>{
    const abnormal=!!s.risks&&i===n-1;
    const median=Math.round(baseline*step/300000*(.72+.29*Math.sin(i*.9)));
    return {time:now-(n-i)*step,median,abnormal,
      requests:Math.round(median*(.95+.1*Math.cos(i))+(abnormal?s.requests*2:0))};
  });
  return {trend,requests:trend.reduce((n,t)=>n+t.requests,0),baseline};
}

export const behavior:BehaviorSample={
  list(q){
    const {skip,take}=parsePaginationParams(q);
    const search=q.get("q")?.trim().toLowerCase()||"";
    const results=services.filter(s=>(s.method+" "+s.host+s.path).toLowerCase().includes(search));
    return {endpoints:results.slice(skip,skip+take).map(s=>({
      id:s.id, host:s.host, method:s.method, normalizedPath:s.path, observedPort:443,
      requests:series(s,Number(q.get("days")),Date.now()).requests,anomalies:s.risks,total:results.length,
    }))};
  },
  detail(q){
    const s=services.find(s=>s.id===q.get("endpointId"))??services[0];
    const f=findings.find(f=>f.service.id===s.id);
    const now=Date.now();
    const {trend,requests,baseline}=series(s,Number(q.get("days")),now);
    const top=Math.round(requests*.64);
    return {trend,requests,actorCount:2,bytes:requests*1832,sensitive:s.shadow?168:0,distinct:s.shadow?168:0,
      incomplete:false,mature:true,current:s.requests,ref:{median:baseline,days:30,samples:20},
      ips:[{name:"192.0.2.17",location:"华东",count:top},{name:"198.51.100.28",location:"华南",count:requests-top}],
      actors:[{name:"app-web",count:top},{name:"app-mobile",count:requests-top}],
      events:f?[{time:new Date(now-60000).toISOString(),reason:f.reason,code:f.rule.code,factId:s.id}]:[],
    };
  },
};

export function network(hours:number):Report {
  const end=Date.now(), seconds=hours*3600;
  const n=hours===1?60:hours===24?96:84;
  const step=seconds*1000/n;
  const points=Array.from({length:n},(_,i)=>{
    const requests=Math.round(step/60000*(1900+620*Math.sin(i*.22)+380*Math.cos(i*.83)+(i===n-5?1500:0)));
    const bytes=requests*1730;
    return {time:end-(n-i)*step,requests,known:requests,bytes,client:Math.round(requests*.007),
      server:Math.round(requests*(i>n-6?.018:.001)),rxBps:requests*620000/step,txBps:bytes*1000/step};
  });
  const last=points[n-1];
  const total=points.reduce((n,p)=>n+p.requests,0);
  const sum=services.reduce((n,s)=>n+s.requests,0);
  const top=services.map(s=>{
    const requests=Math.floor(total*s.requests/sum);
    return {host:s.host,requests,bytes:requests*1730};
  }).sort((a,b)=>b.bytes-a.bytes).slice(0,5);
  return {configured:true,name:"api-west",device:"eth0",end,step,lastSeen:end,heartbeat:new Date(end).toISOString(),
    seconds,rx:total*620,tx:total*1730,drops:0,errors:0,latest:{rxBps:last.rxBps,txBps:last.txBps,at:end},points,top};
}
