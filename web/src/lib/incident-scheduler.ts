import {enabled,reviewStart,retainTriggers} from "./review-signals";
import {securitySignal} from "./review";
import {sshDistribution} from "./log-archive";
import {allowed} from "./log-evidence";
import { isGateway } from "./alert-providers";
import { externalName } from "./external-guidance";
import { flushAlertMail } from "./alert-mail";
import { flushMail, flushDiscoveryMail } from "./incident-mail";
import { samplingOnly } from "./incident-workflow";
import { advanceWorkflows } from "./incident-recovery";
import { flushNotifications, record, team } from "./incident-notifications";
import { digest } from "./external-alerts";
import { externalSignal, reconcileAlerts } from "./external-triage";
import { getAdminCredentials } from "./auth";
import type { Incident, Prisma } from "@prisma/client";
import { assignEndpoint, businessRule } from "./business";
import { ATTACK_RULES } from "./risk-review";
import { aggregateTraffic, windowMs, thresholds, type HealthEndpoint } from "./business-health";
import { businessEndpoints, visitBuckets } from "./business-traffic";
import { ACTIONABLE_FACT_WHERE } from "./fact-eligibility";
import { active as activeAlerts } from "./alert-scope";
import {nginxMetrics,securityDetail} from "./host-security";
import { labels } from "./host-history";
import { correlate, signalUpdate, type Observation } from "./incidents";
import prisma from "./prisma";

const pathName = (p:Omit<HealthEndpoint,"businessId">)=>
  p.method+" "+p.host+(p.observedPort?":"+p.observedPort:"")+p.normalizedPath;
const noTraffic = {requests:null,known:null,failures:null};

export async function trafficSnapshot(tx:Prisma.TransactionClient, at:Date) {
  const groups = await tx.businessSystem.findMany({select:{id:true,name:true,owner:true,importance:true,rules:true}});
  const systems = groups.map(s=>({...s,rules:businessRule.array().parse(s.rules)}));
  if (!systems.length) return {systems,rows:[],endpoints:new Map<string,HealthEndpoint>()};
  const endpoints = new Map<string,HealthEndpoint>();
  for (const endpoint of await businessEndpoints(tx)) {
    const {id} = assignEndpoint(endpoint,systems);
    if (id) endpoints.set(endpoint.id,{...endpoint,businessId:id});
  }
  const visits = await visitBuckets(tx,+at,2);
  return {systems,endpoints,rows:aggregateTraffic(systems,endpoints,visits)};
}

async function observations(tx:Prisma.TransactionClient, at:Date) {
  const pending = new Set<string>();
  const signals:Observation[] = [];
  const {systems,endpoints,rows}=await trafficSnapshot(tx,at);
  const traffic=new Map(rows.map(r=>[r.system.id,r.windows]));
  // Keep unassigned findings visible to administrators without fabricating inventory or granting team access.
  const unassigned=(host:string|null,key:string)=>{
    const id="unassigned:"+digest(host??key);
    if(!systems.some(s=>s.id===id))systems.push({id,name:"待归属 · "+(host??"目标未知"),owner:"",importance:"一般",rules:[]});
    return id;
  };
  for (const g of await reconcileAlerts(tx,at)) {
    const gateway=isGateway(g);
    const targets=gateway&&g.endpointId?[g.method+" "+g.host+(g.port?":"+g.port:"")+g.path]:[];
    signals.push({...noTraffic,businessId:unassigned(g.host,g.key),kind:gateway?"gateway":"external",sourceId:g.key,fingerprint:"external:"+g.key,
      reopenCount:null,resource:null,endpoints:targets,openedAt:g.first,lastSeenAt:g.last,...externalSignal(g)});
  }
  for (const {system,current,previousRate,abnormalWindows,paths} of rows) {
    if (current.known<thresholds.known) pending.add(system.id);
    if (!abnormalWindows) continue;
    signals.push({
      businessId:system.id,reopenCount:null,sourceId:"5xx",fingerprint:"5xx",kind:"traffic",resource:null,
      title:"5xx 错误率异常",severity:"high",openedAt:at,lastSeenAt:at,
      detail:`5 分钟内 ${current.requests} 次请求，已知状态 ${current.known} 次，5xx ${current.failures} 次（${current.rate?.toFixed(2)}%），前窗 ${previousRate===null?"—":previousRate.toFixed(2)+"%"}`,
      requests:current.requests,known:current.known,failures:current.failures,
      endpoints:paths.sort((a,b)=>b.failures-a.failures).map(pathName),
    });
  }

  const facts = await tx.riskFact.findMany({where:ACTIONABLE_FACT_WHERE,select:{
    id:true,title:true,endpointId:true,severity:true,firstSeenAt:true,lastSeenAt:true,source:true,
    endpoint:{select:{method:true,normalizedPath:true,observedPort:true,asset:{select:{host:true}}}},
    evidences:{where:{excludedAt:null},orderBy:{occurredAt:"desc"},take:1,select:{attackImpact:true,visitId:true}},
    status:true,occurrenceCount:true,reopenCount:true,rule:{select:{name:true,code:true}},
  }});
  // Silence is meaningful only when this endpoint still has complete traffic samples.
  const attempts=facts.filter(f=>f.status!=="confirmed"&&ATTACK_RULES.includes(f.rule.code)&& +f.lastSeenAt<=+at-2*windowMs);
  const sampled=async(end:number)=>new Set((await tx.apiVisit.groupBy({by:["endpointId"],where:{
    endpointId:{in:attempts.map(f=>f.endpointId)},incomplete:false,httpStatus:{not:null},
    occurredAt:{gt:new Date(end-windowMs),lte:new Date(end)}}})).map(v=>v.endpointId));
  const quiet=new Set<string>();
  if(attempts.length){
    const recent=await sampled(+at),previous=await sampled(+at-windowMs);
    for(const f of attempts)if(recent.has(f.endpointId)&&previous.has(f.endpointId))quiet.add(f.id);
    if(quiet.size){
      await tx.riskFact.updateMany({where:{id:{in:[...quiet]},status:{in:["open","reopened"]}},data:{status:"observing"}});
      await tx.auditLog.createMany({data:attempts.filter(f=>quiet.has(f.id)).map(f=>({actor:"系统",action:"fact.attackQuiet",
        targetType:"risk_fact",targetId:f.id,detailJson:{previousStatus:f.status,cycle:f.reopenCount,occurrenceCount:f.occurrenceCount,nextStatus:"observing"}}))});
    }
  }
  const requests=enabled()?new Map<string,string>():null;
  for (const f of facts) {
    if(quiet.has(f.id))continue;
    const endpoint = endpoints.get(f.endpointId);
    if(f.evidences[0]?.visitId)requests?.set("risk:"+f.id,"visit:"+f.evidences[0].visitId);
    const host=f.endpoint.asset.host;
    const guide=f.source==="external"&&externalName(f.rule.name);
    const businessId=endpoint?.businessId??unassigned(host,f.id);
    signals.push({
      ...noTraffic,businessId,reopenCount:f.reopenCount,sourceId:f.id,fingerprint:"risk:"+f.id,kind:"risk",
      openedAt:f.reopenCount?f.lastSeenAt:f.firstSeenAt,lastSeenAt:f.lastSeenAt,
      severity:enabled()?(f.evidences[0]?.attackImpact||f.status==="confirmed"&&f.severity==="critical"?"critical":f.severity==="critical"?"high":f.severity):f.severity,title:guide&&f.title.startsWith(f.rule.name)?guide.title+" · "+f.title:f.title,resource:null,endpoints:[pathName(endpoint??{...f.endpoint,host})],
      detail:`${f.source==="external"?"第三方告警 · ":""}${f.rule.name} · 累计命中 ${f.occurrenceCount} 次 · 复发 ${f.reopenCount} 次`,
    });
  }

  const businesses = {select:{id:true}};
  const alerts = await tx.hostAlert.findMany({
    where:activeAlerts,
    include:{monitor:{select:{name:true,kind:true,businesses}},logEvidence:{where:{slot:"sources",expiresAt:{gt:at}},select:{sealed:true}},agent:{select:{name:true,collectionPolicy:true,businesses}},ssh:{select:{name:true,businesses}}},
  });
  for (const a of alerts) {
    const source = a.monitor??a.agent??a.ssh;
    // Upstream log counters have no business attribution. Keep them in HostAlert.
    if (!source || nginxMetrics.includes(a.metric)) continue;
    const resource = a.monitor ? "monitor:"+a.monitorId : a.agent ? "agent:"+a.agentId : "ssh:"+a.sshId;
    const metric = labels[a.metric as keyof typeof labels]??a.metric;
    const success=enabled()&&a.metric==="sshFailures"&&a.agent&&allowed(a.agent.collectionPolicy,a.metric)&&a.logEvidence.length&&
      sshDistribution(a.id,a.logEvidence[0].sealed)?.some(s=>s.success);
    let targets=source.businesses;
    if (!a.monitor && (targets.length>1||(!targets.length&&success))) {
      const id="unassigned:host:"+resource;
      if (!systems.some(s=>s.id===id)) systems.push({id,name:(targets.length?"共享主机":"未归属主机")+" · "+source.name,owner:"",importance:"一般",rules:[]});
      targets=[{id}];
    }
    for (const business of targets) signals.push({
      ...noTraffic,businessId:business.id,reopenCount:null,kind:a.monitor?"service":"host",resource,endpoints:[],
      sourceId:a.id,fingerprint:resource+":"+a.metric,openedAt:a.openedAt,lastSeenAt:a.lastSeenAt,
      title:source.name+" · "+(a.monitor?a.monitor.kind.toUpperCase()+" 检查异常":metric),
      severity:success?"critical":a.monitor || ["disk","stale"].includes(a.metric)?"high":"medium",
      detail:(success?"同一来源和账号认证失败后登录成功，需核实授权 · ":"")+(a.monitor?"连续 "+a.threshold+" 次检查失败":a.metric==="stale"?"超过 "+a.threshold+" 秒未采样":
        securityDetail(a.metric,a.value)??`使用率 ${a.value?.toFixed(1)??"—"}% · 阈值 ${a.threshold}%`)+
        (source.businesses.length>1?" · "+source.businesses.length+" 个业务共享":""),
    });
  }
  return {systems,signals,pending,traffic,requests};
}

const identity = (businessId:string, kind:string, id:string)=>JSON.stringify([businessId,kind,id]);

export async function initialDispatch(tx:Prisma.TransactionClient,businessId:string,_owner:string,signals:{kind:string;fingerprint?:string}[],at:Date) {
  const config=await tx.businessSystem.findUnique({where:{id:businessId},select:{defaultAssigneeId:true}});
  const id=config?.defaultAssigneeId;
  const member=id && id!=="admin" ? (await team(tx,businessId)).find(m=>m.id===id):undefined;
  const assignee=id==="admin"?getAdminCredentials().username:member?.username??null;
  return {
    fields:{assignee,assigneeMemberId:member?.id??null,dueAt:new Date(+at+15*60000)},
    notify:(item:Incident)=>record(tx,item,"create",assignee?"自动分派给 "+assignee:"等待分派或认领",at,"系统",samplingOnly("create",signals)),
  };
}

export async function syncIncidents(now=Date.now()) {
  const at = new Date(now);
  return prisma.$transaction(async tx=>{
    // Only one instance can reconcile a snapshot. A failed read leaves existing events untouched.
    const [lock] = await tx.$queryRaw<{acquired:boolean}[]>`SELECT pg_try_advisory_xact_lock(1868786796, 2) AS acquired`;
    if (!lock.acquired) return;
    const {systems,signals,pending,traffic,requests} = await observations(tx,at);
    const incoming = new Map(signals.map(s=>[identity(s.businessId,s.kind,s.sourceId),s]));
    // Manually closed incidents still consume their ongoing signals until the episode ends.
    const open = await tx.incident.findMany({where:{endedAt:null},include:{signals:{where:{endedAt:null}}}});
    const remaining = [];
    const recurring=new Map<string,string>();
    for (let incident of open) {
      // Start the response clock for active incidents carried over from before workflow support.
      if (incident.stage==="pending" && !incident.dueAt && !incident.assignee) {
        const dispatch=await initialDispatch(tx,incident.businessId,incident.owner,incident.signals,at);
        const item=await tx.incident.update({where:{id:incident.id},data:{...dispatch.fields,revision:{increment:1}}});
        await dispatch.notify(item);
        incident={...incident,...item};
      }
      let active = false;
      let latest = incident.lastSeenAt;
      for (const old of incident.signals) {
        // Keep the original case and its dispositions when reclassifying a live Sigma signal.
        const gatewayKey=identity(incident.businessId,"gateway",old.sourceId);
        const key = old.kind==="external" && incoming.has(gatewayKey)?gatewayKey:identity(incident.businessId,old.kind,old.sourceId);
        const next = incoming.get(key);
        const update = signalUpdate(old,next,pending.has(incident.businessId),at);
        if (update) await tx.incidentSignal.update({where:{id:old.id},data:update});
        if (update && "endedAt" in update) {
          if(next&&next.kind==="risk")recurring.set(key,incident.id);
          continue;
        }
        incoming.delete(key);
        active=true;
        if (next && next.lastSeenAt>latest) latest=next.lastSeenAt;
      }
      if (!active || latest>incident.lastSeenAt) await tx.incident.update({
        where:{id:incident.id},data:{lastSeenAt:latest,endedAt:active?null:at,...(!active && {revision:{increment:1}})},
      });
      if (!active) {
        const body=incident.stage==="closed"?"手动结案后，所有信号已结束":"所有信号已结束，将核对关联风险和恢复条件";
        if (incident.businessId.startsWith("unassigned:host:"))
          await tx.incidentActivity.create({data:{incidentId:incident.id,actor:"系统",action:"inactive",body,at,recipients:[]}});
        else await record(tx,incident,"inactive",body,at,"系统",samplingOnly("inactive",incident.signals));
      }
      if (active && incident.stage!=="closed") remaining.push({...incident,lastSeenAt:latest});
    }
    const fresh:Observation[]=[],reopened:Observation[]=[];
    for(const [key,s] of incoming){
      // Existing cases keep their original signal lifetime. Only new episodes use the rollout policy.
      if(enabled()&&securitySignal(s)&&(s.severity!=="critical"||+s.lastSeenAt<reviewStart()))continue;
      (recurring.has(key)?reopened:fresh).push(s);
    }
    // Never attach a recurrence to the still-active case that contains its prior cycle.
    for (const batch of [...correlate(fresh,remaining,requests),...correlate(reopened,[],requests)]) {
      const business = systems.find(s=>s.id===batch.businessId)!;
      const rows = batch.signals.map(({businessId:_,...s})=>({...s,observedAt:s.lastSeenAt}));
      const existing = remaining.find(i=>i.id===batch.incidentId);
      const lastSeenAt = rows.reduce((max,s)=>s.lastSeenAt>max?s.lastSeenAt:max,existing?.lastSeenAt??batch.openedAt);
      const data = {lastSeenAt,signals:{createMany:{data:rows}}};
      if (existing) {
        await tx.incident.update({where:{id:existing.id},data:{...data,revision:{increment:1}}});
        await record(tx,existing,"attached","新增 "+rows.length+" 条异常信号",at,"系统",samplingOnly("attached",rows));
      } else {
        const previous = await tx.incidentSignal.findFirst({
          where:{endedAt:{not:null},fingerprint:{in:rows.map(s=>s.fingerprint)},
            incident:{businessId:business.id,OR:[{endedAt:{not:null}},{stage:"closed"}]}},
          orderBy:{endedAt:"desc"},select:{incidentId:true},
        });
        const dispatch=await initialDispatch(tx,business.id,business.owner,rows,at);
        const item=await tx.incident.create({data:{...data,...dispatch.fields,businessId:business.id,businessName:business.name,
          owner:business.owner,importance:business.importance,openedAt:batch.openedAt,previousId:recurring.get(identity(business.id,rows[0].kind,rows[0].sourceId))??previous?.incidentId}});
        await dispatch.notify(item);
      }
    }
    await advanceWorkflows(tx,at,traffic);
  },{timeout:30000,isolationLevel:"RepeatableRead"});
}

const state = globalThis as typeof globalThis & { oculaIncidentTimer?:NodeJS.Timeout };
export function startIncidentMonitor() {
  if (state.oculaIncidentTimer) return;
  const run = ()=>Promise.all([syncIncidents(),retainTriggers(prisma,Date.now()),flushNotifications(),flushMail(),flushDiscoveryMail(),flushAlertMail()]).catch(e=>console.warn("[ocula] incident sync failed",e instanceof Error?e.name:"unknown"));
  state.oculaIncidentTimer=setInterval(run,60000);
  state.oculaIncidentTimer.unref();
  void run();
}
