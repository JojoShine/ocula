import { egressScope } from "./egress-scope";
import {setImmediate as yieldToIO} from "node:timers/promises";
import {readVersionReview} from "./review-precompute";
import {addSource,evidenceSources,webSource} from "./review-sources";
import {crowdSources} from "./external-alerts";
import {sshDistribution} from "./log-archive";
import {allowed} from "./log-evidence";
import type {Prisma} from "@prisma/client";
import {isGateway,probeRule} from "./alert-providers";
import {guidance} from "./external-guidance";
import {TRAVERSAL_RULE} from "./attack-outcome";
import {pendingGroups} from "./external-triage";
import {ACTIONABLE_FACT_WHERE,ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "./fact-eligibility";
import {securityLabels,windowsAlerts} from "./host-security";
import {hostSnapshot,type HostSystem} from "./host-metrics";
import {evaluateHostAdvisories,parseSoftwareAudit} from "./host-advisories";
import {matchComponentCves,type AdvisoryCatalog,type CveRule} from "./cve-catalog";
import {loadActiveCatalog} from "./cve-catalog-store";
import {ATTACK_RULES,DATA_RULES,PRACTICE_RULES} from "./risk-review";
import {riskNames} from "./traffic-class";
import {intrusion,type Review} from "./review";
import {derive,digestKey,group,observationKey,observationTitle} from "./review-signals";
import prisma from "./prisma";

const day=86400000;
const beijing=new Intl.DateTimeFormat("zh-CN",{timeZone:"Asia/Shanghai",year:"numeric",month:"numeric",day:"numeric",hour:"numeric",minute:"2-digit",second:"2-digit"});
const rank=(s:string)=>Math.max(0,["low","medium","high","critical"].indexOf(s));
type Tx=Prisma.TransactionClient;
import {reviewActions as actions} from "./review";
export type Decision={action:keyof typeof actions;note:string;expires?:number;last:number;priority?:number;incident?:string};
export const targetType="security_review";

type Patch={id:string;title:string;priority:number;candidate:boolean;fix:string;details:string[];cves:Set<string>};
type Inventory=Map<string,{name:string;id:string;os:string;at:number;patches:Patch[]}>;
// Only the latest inventory per client. Transactions never share the GET client's cache.
const inventories=new WeakMap<Tx,{catalog:AdvisoryCatalog;hosts:Inventory;rows:Review[]}>();

function hostPatches(name:string,os:string,separate:string,summary:ReturnType<typeof evaluateHostAdvisories>){
  const local=new Map<string,Patch>();
  function push(component:string,version:string,fix:string,cves:string[],priority:number,info:string,candidate:boolean,upstreamFix?:string){
    const parts=[os,component,version,candidate?"":fix,candidate,separate];
    const key=JSON.stringify(parts);
    let patch=local.get(key);
    if(!patch){
      patch={id:"version:"+digestKey(...parts),title:component+" "+version,priority,candidate,fix,details:[],cves:new Set()};
      local.set(key,patch);
    }
    patch.priority=Math.max(patch.priority,priority);
    const evidence=candidate?(upstreamFix?"上游修复版本 "+upstreamFix:""):fix;
    const detail=[name,info,evidence,cves.join(" ")].filter(Boolean).join(" · ");
    patch.details.push(detail);
    for(const cve of detail.match(/CVE-\d{4}-\d+/gi)??[])patch.cves.add(cve);
  }
  for(const a of summary.advisories)push(a.component,a.currentVersion,a.recommendedVersion,a.cveIds??[],rank(a.severity),a.reason,!!a.componentId,a.upstreamFix);
  for(const a of summary.pendingBackports??[])push(a.component,a.version,"待核对厂商回补",a.cveIds,0,"",true);
  return [...local.values()];
}

export async function versionGroups(tx:Tx){
  const [{catalog},agents,ssh]=await Promise.all([loadActiveCatalog(),
    tx.agentNode.findMany({where:{status:"active"},select:{id:true,name:true,statsJson:true}}),
    tx.sshDevice.findMany({where:{paused:false},select:{id:true,name:true,snapshot:true,softwareAudit:true}})]);
  const previous=inventories.get(tx);
  const hosts:Inventory=new Map();
  const now=new Date();
  const ranges=new Map<string,CveRule[]>();
  function match(name:string,version:string){
    const key=JSON.stringify([name,version]);
    if(!ranges.has(key))ranges.set(key,matchComponentCves(name,version,catalog));
    return ranges.get(key)!;
  }
  function add(name:string,id:string,host:HostSystem,raw:unknown){
    const audit=parseSoftwareAudit(raw);
    if(!audit)return;
    const at=Date.parse(audit.auditedAt);
    if(!Number.isFinite(at))return;
    const arch=audit.architecture?.replace(/^x86_64$/,"amd64").replace(/^aarch64$/,"arm64")??"未知-"+id;
    const os=[host.osId||host.osName||"系统未知",host.osVersion||"版本未知",audit.architecture?arch:"架构未知"].join(" ");
    // Environmental changes and age-based recommendations matter even without a new audit.
    const kernelMonths=Math.floor((+now-Date.parse(audit.kernelBuiltAt??""))/(30*day));
    const stale=audit.components.map(c=>+now-Date.parse(c.builtAt??"")>24*30*day);
    const fingerprint=digestKey(id,name,host.osId,host.osName,host.osVersion,host.kernel,audit,
      now.getUTCFullYear(),kernelMonths,stale);
    let patches=previous?.catalog===catalog?previous.hosts.get(fingerprint)?.patches:undefined;
    if(!patches){
      const summary=evaluateHostAdvisories(host,audit,now,catalog,undefined,match);
      const separate=!host.osVersion||!audit.architecture||!(host.osId||host.osName)?id:"";
      patches=hostPatches(name,os,separate,summary);
    }
    hosts.set(fingerprint,{name,id,os,at,patches});
  }
  for(const a of agents){
    const stats=a.statsJson as Record<string,unknown>|null,host=hostSnapshot(stats);
    if(host)add(a.name,a.id,host,stats?.softwareAudit);
  }
  // Let pending heartbeats run between batches during a cold rebuild.
  let nextYield=Date.now()+20;
  for(const d of ssh)if(d.snapshot){
    add(d.name,d.id,d.snapshot as HostSystem,d.softwareAudit);
    if(Date.now()>=nextYield){
      await yieldToIO();
      nextYield=Date.now()+20;
    }
  }
  const order=[...hosts.keys()];
  const unchanged=previous?.catalog===catalog && previous.hosts.size===hosts.size &&
    [...previous.hosts.keys()].every((key,i)=>key===order[i]);
  const rows=unchanged?previous.rows:mergePatches(hosts);
  inventories.set(tx,{catalog,hosts,rows});
  // Never attach decisions, incident links or admin history to the shared snapshot.
  return rows.map<Review>(r=>({...r,details:r.details.slice(),sources:r.sources.slice(),
    links:[],facts:[],alerts:[],origins:[],history:[]}));
}

function mergePatches(hosts:Inventory){
  const groups=new Map<string,{row:Review;ids:Set<string>;cves:Set<string>}>();
  for(const {name,id,os,at,patches} of hosts.values()){
    for(const p of patches){
      let bucket=groups.get(p.id);
      if(!bucket){
        const row=group(p.id,"patch",p.title,os,at,at);
        row.state=p.candidate?"watch":"fix";
        row.verdict=p.candidate?"版本候选 · 待核实回补":"待整改 · 核对适用性";
        row.countLabel="台主机";
        row.priority=p.priority;
        bucket={row,ids:new Set(),cves:new Set()};
        groups.set(p.id,bucket);
      }
      const {row,ids,cves}=bucket;
      ids.add(id);
      row.count=ids.size;
      row.first=Math.min(row.first,at);row.last=Math.max(row.last,at);
      row.priority=Math.max(row.priority,p.priority);
      if(p.candidate)row.recommendation=p.fix;
      if(!row.sources.includes(name))row.sources.push(name);
      row.details.push(...p.details);
      for(const cve of p.cves)cves.add(cve);
    }
  }
  return [...groups.values()].map(({row,cves})=>{
    if(cves.size){row.cveCount=cves.size;row.verdict+=" · "+cves.size+" 个 CVE";}
    return row;
  });
}

async function factsAndSources(tx:Tx,now:number){
  const facts=await tx.riskFact.findMany({where:{OR:[ACTIONABLE_FACT_WHERE,
    {AND:[ELIGIBLE_FACT_WHERE,{lastSeenAt:{gte:new Date(now-30*day)}}]}]},
    select:{id:true,title:true,severity:true,source:true,status:true,occurrenceCount:true,reopenCount:true,firstSeenAt:true,lastSeenAt:true,
      asset:{select:{host:true}},endpoint:{select:{normalizedPath:true,method:true,observedPort:true}},rule:{select:{name:true,code:true}},
      externalAlerts:{select:{provider:true},distinct:["provider"]},
      evidences:{where:RISK_EVIDENCE_WHERE,orderBy:{occurredAt:"desc"},select:{visitId:true,attackImpact:true,id:true,sourceIp:true}}}});
  const {byVisit:visit,source}=await evidenceSources(tx,facts.flatMap(f=>f.evidences));
  const result=new Map<string,Review>();
  for(const f of facts){
    const e=f.evidences[0],code=f.rule.code,v=e?.visitId?visit.get(e.visitId):null;
    const domain=["LOGIN_BRUTE_FORCE_BURST","SHADOW_API_SENSITIVE_FLOW","WEAK_PASSWORD_LOGIN","CLEARTEXT_PASSWORD_TRANSPORT","CLEARTEXT_BASIC_AUTH"].includes(code)||DATA_RULES.includes(code)?"api":
      ATTACK_RULES.includes(code)||code===TRAVERSAL_RULE||f.source==="external"?"web":"patch";
    const urgent=!!e?.attackImpact||f.status==="confirmed"&&f.severity==="critical";
    const state=!["open","reopened","confirmed","observing"].includes(f.status)?"done":
      f.status==="observing"||f.severity==="low"&&PRACTICE_RULES.includes(code)?"watch":
      f.status==="confirmed"&&!urgent?"fix":"pending";
    const origin=v?.ip&&["peer","proxy"].includes(v.sourceBasis)&&!/^127\.|^::1$/.test(v.ip)?v.ip:null;
    const target=f.asset.host+":"+f.endpoint.observedPort;
    const identity=e?.visitId&&f.occurrenceCount===1&&(urgent||f.source==="external")?digestKey("visit",e.visitId,state):domain==="web"&&origin&&f.occurrenceCount===1&&v?digestKey(target,code,origin,v.agentId,Math.floor(+f.lastSeenAt/300000),state):f.id;
    const key="fact:"+identity;
    const r=result.get(key)??group(key,domain,f.rule.name,f.endpoint.observedPort?target:f.asset.host,+f.firstSeenAt,+f.lastSeenAt);
    r.first=Math.min(r.first,+f.firstSeenAt);r.last=Math.max(r.last,+f.lastSeenAt);r.state=state;
    r.priority=Math.max(result.get(key)?.priority??0,urgent?3:Math.min(2,rank(f.severity)));
    if(!result.has(key))r.count=0;
    if((!urgent&&f.source!=="external")||!e?.visitId||!r.count)r.count+=f.occurrenceCount;
    for(const ev of f.evidences)addSource(r,source(f.asset.host,ev));
    r.sources=[...new Set([...r.sources,f.source,...f.externalAlerts.map(a=>a.provider)])];
    r.verdict=e?.attackImpact?"已证实影响":f.status==="confirmed"?"已确认风险":domain==="web"?"仅尝试":"需核对证据";
    r.facts.push(f.id);r.details.push(f.endpoint.method+" "+f.endpoint.normalizedPath+" · "+f.title+" · "+f.occurrenceCount+" 次");
    r.links.push("risk:"+f.id+":"+f.reopenCount);
    result.set(key,r);
  }
  return [...result.values()];
}

export async function loadRows(tx:Tx,now:number,versions:boolean,admin=false,agent?:string){
  const outbound=agent?{}:(await egressScope(tx)).risks;
  const softwareRows=()=>tx===prisma?readVersionReview(()=>versionGroups(tx)):versionGroups(tx);
  const [facts,host,observations,external,watch,signals,derived,software,history]=await Promise.all([
    agent?[]:factsAndSources(tx,now),
    tx.hostAlert.findMany({where:{agentId:agent??{not:null},metric:{in:intrusion},OR:[{resolvedAt:null},{lastSeenAt:{gte:new Date(now-30*day)}}]},
      include:{logEvidence:{where:{slot:"sources",expiresAt:{gt:new Date(now)}},select:{sealed:true}},agent:{select:{collectionPolicy:true,name:true,lastHeartbeatAt:true,businesses:{select:{name:true}}}}},orderBy:{lastSeenAt:"desc"}}),
    agent?[]:tx.observationRisk.findMany({where:{...outbound,OR:[{status:{in:["open","confirmed"]}},{lastAt:{gte:new Date(now-7*day)}}]},select:{id:true,kind:true,agentId:true,subject:true,firstAt:true,lastAt:true,codes:true,status:true,note:true,evidence:true}}),
    agent?[]:pendingGroups(tx),agent?[]:pendingGroups(tx,false,undefined,"observing"),
    tx.incidentSignal.findMany({where:{OR:[{incident:{stage:{not:"closed"}}},{lastSeenAt:{gte:new Date(now-30*day)}}]},
      select:{kind:true,sourceId:true,reopenCount:true,incidentId:true,incident:{select:{stage:true}}}}),
    agent?{rows:[],truncated:false,attached:new Map<string,number>()}:derive(tx,now,day),versions?softwareRows():[],
    tx.auditLog.findMany({where:{targetType},orderBy:[{createdAt:"desc"},{id:"desc"}],select:{id:true,createdAt:true,detailJson:true,actor:true,targetId:true}}),
  ]);
  const rows=[...facts,...software];
  for(const a of host){
    const r=group("host:"+a.agentId+":"+a.metric,"host",securityLabels[a.metric as keyof typeof securityLabels]??windowsAlerts[a.metric as keyof typeof windowsAlerts],a.agent?.name??"主机未归属",+a.openedAt,+a.lastSeenAt);
    r.alerts=[{id:a.id,agentId:a.agentId!}];r.sources=["统一 Agent",...a.agent?.businesses.map(b=>b.name)??[]];
    r.details=[beijing.format(a.openedAt)+" · "+(a.resolvedAt?"历史告警已恢复":!a.agent?.lastHeartbeatAt||now- +a.agent.lastHeartbeatAt>120000?"采集过期 · 当前未知":"告警中")+" · 触发阈值 "+a.threshold+" · 最近触发值 "+a.value];
    r.countLabel="次告警";r.links=["host:"+a.id];r.verdict="待复核 · 未证实入侵";
    if(!["sshFailures","sudoDenied"].includes(a.metric))r.priority=2;
    if(a.agent&&allowed(a.agent.collectionPolicy,a.metric)&&a.logEvidence.length){
      const entries=sshDistribution(a.id,a.logEvidence[0].sealed);
      if(entries){
        if(admin)r.origins=[...new Set(entries.map(s=>s.ip))];
        if(entries.some(s=>s.success)){r.priority=3;r.verdict="同源同账号失败后认证成功 · 需核实授权"}
      }
    }
    rows.push(r);
  }
  const readings=observations.filter(o=>o.kind==="reading");
  const readIps=readings.length?await tx.$queryRaw<{id:string;host:string;ip:string;basis:string}[]>`
    SELECT DISTINCT o.id,a.host,v.ip,v."sourceBasis" AS basis
    FROM "ObservationRisk" o JOIN "ApiVisit" v ON v."agentId"=o."agentId" AND v.actor=o.subject
      AND v."occurredAt" BETWEEN o."firstAt" AND o."lastAt"
    JOIN "ApiEndpoint" ep ON ep.id=v."endpointId" JOIN "Asset" a ON a.id=ep."assetId"
    WHERE o.id=ANY(${readings.map(o=>o.id)}::text[]) AND v.ip IS NOT NULL AND v."identitySeen"
      AND (cardinality(v.hashes)>0 OR v.download) AND v."httpStatus" BETWEEN 200 AND 299
      AND NOT a."inventoryExcluded" AND a.exposure<>'internal' AND ep."resourceKind" IN ('api','file')`:[];
  const observationDetails=new Map<string,{at:number;id:string;text:string}[]>();
  for(const o of observations){
    const file=o.kind==="malware"||o.kind==="landed",target=o.kind==="intel",web=o.kind==="url"||o.kind==="inbound";
    const title=observationTitle(o.kind);
    const r=group(observationKey(o),web?"web":file?"host":o.kind==="reading"?"api":"network",title,o.subject,+o.firstAt,+o.lastAt);
    if(o.kind==="reading")for(const s of readIps)if(s.id===o.id)addSource(r,webSource(s.host,s.ip,s.basis));
    r.state=o.status==="observed"?"watch":["open","confirmed"].includes(o.status)?"pending":"done";
    const e=o.evidence as {reason?:string;details?:string[];origin?:{host:string;ip:string;basis:string;direct:boolean}}|null;
    if(web&&e?.origin){
      const {host,ip,basis,direct}=e.origin;
      addSource(r,webSource(host,ip,basis,direct));
    }
    const text=[beijing.format(o.lastAt),o.codes.map(c=>riskNames[c]??c).join("、"),e?.reason,e?.details?.join(" · "),o.note,o.id].filter(Boolean).join(" · ");
    const details=observationDetails.get(r.id)??[];
    details.push({at:+o.lastAt,id:o.id,text});
    observationDetails.set(r.id,details);
    r.sources=[o.agentId];r.links=["observation:"+o.id];r.countLabel="个窗口";
    if(file||target||web){
      r.countLabel="项匹配";r.priority=file?2:1;
      r.verdict=o.kind==="landed"?"文件已写入 · 未确认执行":o.kind==="inbound"?"仅关联来源 IP · 未确认攻击":
        o.kind==="url"?"请求携带链接 · 未确认下载":file?"已观察到程序运行 · 待核实是否授权":"目标匹配 · 待核实用途";
      r.sources=[e?.reason||o.agentId];
    }
    if(o.kind==="egress"&&o.status==="open"&&!o.codes.some(c=>["linked","sequence"].includes(c))){
      r.state="watch";r.priority=0;
    }
    if(o.codes.includes("linked"))r.priority=2;
    rows.push(r);
  }
  const groups=[...external,...watch];
  const crowdIds=groups.filter(g=>g.provider==="crowdsec").map(g=>g.id);
  const crowd=await crowdSources(tx,crowdIds.length?await tx.externalAlert.findMany({where:{id:{in:crowdIds}}}):[]);
  for(const g of groups){
    if(isGateway(g))continue;
    const hits=g.hits-(derived.attached.get(g.key)??0);
    if(!hits){
      if(external.some(x=>x===g))for(const r of derived.rows)if(r.links.includes("external:"+g.key)){
        r.state="pending";r.priority=Math.max(r.priority,1);
      }
      continue;
    }
    const r=group("external:"+g.key,g.provider==="sigma"?"api":"web",g.ruleKey,g.host??"入口待归属",+g.first,+g.last);
    const sample=crowd.get(g.id);
    if(g.host&&sample&&!sample.relay)addSource(r,webSource(g.host,sample.sourceIp,sample.sourceBasis));
    r.count=hits;r.priority=Math.max(0,Math.min(2,g.rank));r.sources=[g.provider];r.details=[g.reason,g.path??"站点级告警"];
    if(g.provider==="crowdsec"&&g.ruleKey===probeRule){
      const info=guidance(g.provider,g.ruleKey);
      r.title=info.title;
      r.countLabel="条告警";
      r.verdict=g.probeSignal===1?"重复探测达到频次门槛，未证实入侵":g.probeSignal?"探测伴随其他信号，需核实":
        sample?.relay?"本站网关转发，客户端待核实":"路径探测，未证实入侵";
      r.probeSummary=g.latestContext?"最近一批 · "+g.latestContext.replace(/^同批/,""):r.verdict;
      r.recommendation=info.check;
      r.details=[...(sample?.relay?["本站连接对端 "+sample.sourceIp+"，未还原客户端，不按频次升级"]:[]),g.reason,...(g.latestContext?[r.probeSummary]:[]),
        "每条告警可以包含多次请求。"+info.signal,info.action,"CrowdSec · "+g.ruleKey];
    }
    r.links=["external:"+g.key];r.state=watch.some(w=>w===g)?"watch":"pending";rows.push(r);
  }
  const cases=new Map<string,typeof signals>();
  for(const s of signals){
    const k=s.kind+":"+s.sourceId+(s.kind==="risk"?":"+(s.reopenCount??0):"");
    cases.set(k,[...cases.get(k)??[],s]);
  }
  const byId=new Map<string,Review>();
  for(const r of [...rows,...derived.rows]){
    const prior=byId.get(r.id);
    if(!prior){byId.set(r.id,r);continue}
    if(r.priority>prior.priority)prior.verdict=r.verdict;
    prior.first=Math.min(prior.first,r.first);prior.last=Math.max(prior.last,r.last);prior.count+=r.count;
    if(prior.id.startsWith("observation:")&&prior.state==="watch"&&r.state==="watch"&&prior.count>=2&&prior.last-prior.first>=300000&&prior.last>=now-day){
      prior.state="pending";prior.priority=1;prior.verdict="持续异常 · 待核对业务用途";
    }
    for(const s of r.webSources??[])addSource(prior,s);
    prior.origins=[...new Set([...prior.origins,...r.origins])];
    prior.sources=[...new Set([...prior.sources,...r.sources])];
    prior.alerts.push(...r.alerts);prior.details.push(...r.details);prior.links.push(...r.links);
    prior.blocked=(prior.blocked??0)+(r.blocked??0);
    if(r.state==="pending"){prior.state="pending";prior.priority=Math.max(prior.priority,r.priority)}
  }
  // Sort evidence independently of the order used to merge risk states.
  for(const [id,details] of observationDetails){
    byId.get(id)!.details=details.sort((a,b)=>b.at-a.at||a.id.localeCompare(b.id)).map(d=>d.text);
  }
  const retained=agent?[]:await tx.auditLog.findMany({where:{targetType:"review_trigger"},orderBy:{createdAt:"desc"},distinct:["targetId"],select:{targetId:true,detailJson:true}});
  for(const h of retained){
    if(byId.get(h.targetId)?.state==="pending")continue;
    const d=h.detailJson as unknown as Review;
    const r=byId.get(h.targetId)??group(h.targetId,d.domain,d.title,d.target,d.first,d.last);
    r.priority=1;r.state="pending";
    if(!byId.has(h.targetId))r.count=d.count;
    r.details.unshift("历史触发窗口 · "+beijing.format(new Date(d.last))+" · "+d.count+" 次 · 原始记录按来源保留");
    byId.set(r.id,r);
  }
  for(const r of byId.values()){
    const attached=[...r.links,"review:"+r.id].flatMap(k=>cases.get(k)??[]);
    r.links=[...new Set(attached.filter(s=>s.incident.stage!=="closed").map(s=>s.incidentId))];
    const decisions=history.filter(h=>h.targetId===r.id);
    if(admin)for(const h of decisions){
      const d=h.detailJson as unknown as Decision;
      r.history.push(beijing.format(h.createdAt)+" · "+h.actor+" · "+actions[d.action]+" · "+d.note+(d.expires?" · 至 "+new Date(d.expires).toLocaleDateString("zh-CN",{timeZone:"Asia/Shanghai"}):""));
    }
    const last=decisions[0]?.detailJson as unknown as Decision|undefined;
    if(last&&(!last.expires||last.expires>now)&&(r.priority!==3||last.priority===3)){
      if(last.action==="fix")r.state="fix";
      if(["ignore","accept"].includes(last.action)||last.action==="close"&&last.last>=r.last)r.state="done";
      if(last.action==="confirm"){r.state="pending";r.verdict="已确认风险";r.priority=2}
    }
    if(r.links.length)r.state="linked";
    else if(attached.length&&last?.action==="incident"&&last.last>=r.last)r.state="done";
    else if(attached.length&&r.domain==="host"&&r.alerts.every(a=>cases.get("host:"+a.id)?.length))r.state="done";
    r.revision=digestKey(r.id,r.last,r.state,decisions[0]?.id,r.count);
  }
  if(admin){
    const web=new Map<string,Review[]>();
    for(const r of byId.values())if(r.domain==="web")for(const ip of r.origins)web.set(ip,[...web.get(ip)??[],r]);
    for(const r of byId.values())if(r.domain==="host")for(const ip of r.origins){
      for(const other of web.get(ip)??[]){
        (r.related??=[]).push(other.title+" · "+other.target+" · "+ip);
        (other.related??=[]).push(r.title+" · "+r.target+" · "+ip);
      }
    }
  }
  return {rows:[...byId.values()].sort((a,b)=>b.priority-a.priority||b.last-a.last),truncated:derived.truncated};
}
export async function reviewQueue(versions=true,admin=false,agent?:string){
  return loadRows(prisma,Date.now(),versions,admin,agent);
}
