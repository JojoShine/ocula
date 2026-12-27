import {activeRoutes} from "@/lib/proxy-routes";
import {randomUUID} from "node:crypto";
import {approval,reportingCatalog,reportingConfig} from "@/lib/agent-reporting";
import {healthEndpoint} from "@/lib/endpoint-kind";
import { recentChecks } from "@/lib/recent-checks";
import { linkCollectors, trafficCollector } from "@/lib/business-collectors";
import { apiPeers } from "@/lib/api-routing";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession, writeAuditLog } from "@/lib/api-auth";
import { assignEndpoint, businessRule, type ApiGroup, type Business, type BusinessRule, type Inventory, type Resource } from "@/lib/business";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";
import { businessHealth, healthPage, hourlyTraffic, windowCount, windowMs, type BusinessHealth, type HealthEndpoint } from "@/lib/business-health";
import { callEdges } from "@/lib/incident-diagnosis";
import { businessEndpoints, visitBuckets } from "@/lib/business-traffic";
import { suggestPrefixes } from "@/lib/business-prefixes";
import { freshHost } from "@/lib/host-metrics";
import { resources as hostResources } from "@/lib/host-history";
import { checkService, isHostAllowed, resolveAllowedHostOptions } from "@/lib/service-check";
import { parseEntry } from "@/lib/business-setup";
import { checkState, enabledMonitorKinds, kinds, monitorInput } from "@/lib/availability";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

const ids = {select:{id:true}};
// Host security and log signals cannot identify which business is affected.
const activeAlerts = {select:{alerts:{where:{resolvedAt:null,metric:{in:[...hostResources]}}}}};
async function inventory(now:number,health:boolean) {
  const [agents,devices,monitors,checks,counts] = await Promise.all([
    prisma.agentNode.findMany({where:{status:"active"},select:{id:true,name:true,mode:true,status:true,lastHeartbeatAt:true,statsJson:true,_count:activeAlerts}}),
    prisma.sshDevice.findMany({select:{id:true,name:true,host:true,paused:true,sampledAt:true,lastError:true,_count:activeAlerts}}),
    prisma.serviceMonitor.findMany({where:{kind:{in:enabledMonitorKinds}},select:{id:true,name:true,kind:true,host:true,port:true,path:true,paused:true,_count:{select:{alerts:{where:{resolvedAt:null}}}}}}),
    recentChecks(prisma,3),
    prisma.$queryRaw<{id:string;total:number;success:number;successMs?:number}[]>`
      SELECT "monitorId" id, count(*)::int total, count(*) FILTER(WHERE ok)::int success
        ${health ? Prisma.sql`, sum(ms) FILTER(WHERE ok)::float8 AS "successMs"` : Prisma.empty}
      FROM "ServiceCheck" WHERE "at">=${new Date(now-86400000)} AND "at"<=${new Date(now)} GROUP BY "monitorId"`,
  ]);
  const resources:Resource[] = [];
  const collectors = [];
  for (const a of agents) {
    const info = a.statsJson && typeof a.statsJson==="object" && !Array.isArray(a.statsJson) ? a.statsJson : null;
    collectors.push(trafficCollector({...a,statsJson:info},now));
    if (!info?.host) continue;
    resources.push({key:"agent:"+a.id,type:"探针",name:a.name,host:a.name.trim().toLowerCase(),alerts:a._count.alerts,
      state:freshHost(info.hostReceivedAt,now)?"正常":"采样过期"});
  }
  for (const d of devices) resources.push({key:"ssh:"+d.id,name:d.name+" · "+d.host,type:"SSH",host:d.host.toLowerCase(),paused:d.paused,
    alerts:d.paused&&!d.lastError?0:d._count.alerts,
    state:d.lastError?"采集失败":d.paused?"已暂停":freshHost(+d.sampledAt,now)?"正常":"采样过期"});
  const checkCounts = new Map(counts.map(c=>[c.id,c]));
  for (const m of monitors) {
    const recent = checks.get(m.id)??[];
    const last = recent[0];
    const stats = checkCounts.get(m.id);
    resources.push({key:"monitor:"+m.id,name:m.name+" · "+m.host+(m.port?":"+m.port:"")+m.path,
      label:m.name,host:m.host,port:m.port,path:m.path,paused:m.paused,
      type:kinds[m.kind as keyof typeof kinds],alerts:m.paused?0:m._count.alerts,
      confirmedDown:checkState(recent)==="open",
      state:m.paused?"已暂停":!last?"待采样":now- +last.at>120000?"采样过期":last.ok?"正常":"异常",
      total:stats?.total??0,success:stats?.success??0,...(health ? {successMs:stats?.successMs??0} : {})});
  }
  return {resources,collectors};
}

// Reuse just the last admin summary while paging within the one-minute refresh cycle.
let lastHealth: BusinessHealth | undefined;

export async function GET(req:Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const {page,pageSize} = parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const scope = params.get("scope");
  const search = (params.get("q")??"").trim().toLowerCase().slice(0,200);
  const at = Date.now();
  const health = params.get("health")==="1";
  const topology = params.get("topology")==="1";
  const list = !health && !topology && !scope && params.get("view")==="list";
  const pagedHealth = health && params.get("view")==="list";
  const filter = params.get("filter") ?? "全部业务";
  const respond = (data: unknown) => Response.json(data, { headers: { "Cache-Control": "no-store" } });
  if (pagedHealth && lastHealth && params.get("at") === String(lastHealth.at) && at - lastHealth.at < 60000) {
    return respond(healthPage(lastHealth, page, pageSize, filter, search));
  }
  const [groups,{resources,collectors},endpoints,risks,visits,links] = await Promise.all([
    prisma.businessSystem.findMany({orderBy:{name:"asc"},include:{agents:ids,devices:ids,monitors:{...ids,where:{kind:{in:enabledMonitorKinds}}}}}),
    inventory(at,health),
    businessEndpoints(prisma,at),
    prisma.riskFact.groupBy({by:["endpointId"],where:ACTIONABLE_FACT_WHERE,_count:{id:true}}),
    pagedHealth ? visitBuckets(prisma,at,windowCount*windowMs/60000,60000) : visitBuckets(prisma,at,2),
    topology ? callEdges(new Date(at-86400000),new Date(at)) : undefined,
  ]);
  const byKey = new Map(resources.map(r=>[r.key,r]));
  const systems:Business[] = groups.map(({agents,devices,monitors,rules,...g})=>{
    const keys = [...agents.map(a=>"agent:"+a.id),...devices.map(d=>"ssh:"+d.id),...monitors.map(m=>"monitor:"+m.id)];
    const linked = keys.map(key=>byKey.get(key)).filter(r=>r!==undefined);
    const web = linked.filter(r=>["HTTP","HTTPS"].includes(r.type) && r.state!=="已暂停");
    const alerts = linked.reduce((n,r)=>n+r.alerts,0);
    const missing = linked.some(r=>r.state!=="正常" && !(r.paused && ["HTTP","HTTPS"].includes(r.type))) || linked.length<keys.length;
    const state = alerts || linked.some(r=>r.state==="异常") ? "资源异常"
      : missing ? "监控不完整" : "正常";
    return {...g,rules:rules as BusinessRule[],resources:keys,activeChecks:web.length,apis:0,risks:0,state,alerts,
      total:web.reduce((n,r)=>n+(r.total??0),0),success:web.reduce((n,r)=>n+(r.success??0),0)};
  });
  const riskCounts = new Map(risks.map(r=>[r.endpointId,r._count.id]));
  const byId = new Map(systems.map(g=>[g.id,g]));
  const matches:Inventory["rows"] = [];
  const apiGroups = new Map<string,ApiGroup>();
  const assigned = new Map<string,HealthEndpoint>();
  const counted=new Set<string>();
  const logicalRows=new Map<string,Inventory["rows"][number]>();
  let unassigned=0,conflicts=0;
  for (const {observed,routed,...e} of endpoints) {
    const {id,reason} = assignEndpoint(e,systems);
    const target = id && byId.get(id);
    const count = riskCounts.get(e.id)??0;
    if (target) {
      const key=target.id+":"+e.logicalId;
      if (!counted.has(key) && !healthEndpoint(e)) target.apis++;
      counted.add(key);
      target.risks+=count;
      assigned.set(e.id,{...e,businessId:target.id,observed,routed});
      if (topology && !healthEndpoint(e)) {
        const key = [target.id,e.host,e.observedPort].join("|");
        const group = apiGroups.get(key) ?? {businessId:target.id,host:e.host,port:e.observedPort,count:0,risks:0};
        group.count++;
        group.risks+=count;
        apiGroups.set(key,group);
      }
    }
    const key=JSON.stringify([e.logicalId,id,reason]);
    const prior=logicalRows.get(key);
    if (prior) {
      prior.hitCount+=e.hitCount;
      prior.risks+=count;
      prior.memberIds?.push(e.id);
      prior.ports?.push(e.observedPort);
    } else {
      logicalRows.set(key,{...e,assigned:id,reason,risks:count,memberIds:[e.id],ports:[e.observedPort]});
      if (!target) {unassigned++;if(reason==="规则冲突")conflicts++;}
    }
  }
  for (const e of logicalRows.values()) {
    const {assigned:id,reason}=e;
    if (!scope || !(scope==="all" || scope===id || scope==="unassigned"&&!id || scope==="conflicts"&&reason==="规则冲突")) continue;
    if (search && !(e.method+" "+e.host+e.normalizedPath+" "+e.ports?.join(" ")).toLowerCase().includes(search)) continue;
    matches.push(e);
  }
  linkCollectors(systems,collectors,assigned.values());
  const hourly = pagedHealth ? hourlyTraffic(assigned,visits) : undefined;
  let rows = businessHealth(systems, resources, assigned, hourly?.windows ?? visits);
  if (health) {
    // Only a currently abnormal window can have a consecutive history to display.
    if (!hourly && rows.some(row => row.abnormalWindows > 0)) {
      const history = await visitBuckets(prisma, at - 2 * windowMs, windowCount - 2);
      if (history.length) {
        const older = history.map(bucket => ({...bucket, index: bucket.index + 2}));
        rows = businessHealth(systems, resources, assigned, [...visits, ...older]);
      }
    }
    const snapshot:BusinessHealth = {at, systems: rows, trend:hourly?.trend};
    if (!pagedHealth) return respond(snapshot);
    snapshot.agents = {healthy:collectors.filter(c=>c.state==="正常").length,total:collectors.length};
    lastHealth = snapshot;
    return respond(healthPage(snapshot, page, pageSize, filter, search));
  }
  for (const row of rows) {
    const system = byId.get(row.id)!;
    system.state = row.state;
    system.healthReasons = row.reasons;
  }
  if (list) {
    const current = Math.min(page, Math.max(1, Math.ceil(systems.length / pageSize)));
    return respond({
      systems: systems.slice((current - 1) * pageSize, current * pageSize), page: current, total: systems.length,
      count: logicalRows.size, unassigned, conflicts, rows: [], resources: [], monitorHosts: [], apiGroups: [],
    } satisfies Inventory);
  }
  const current = Math.min(page,Math.max(1,Math.ceil(matches.length/pageSize)));
  let suggestions:Inventory["suggestions"];
  if (scope==="unassigned" && !search) {
    const candidates=suggestPrefixes(endpoints,systems.flatMap(s=>s.rules));
    const meta=buildPaginationMeta(candidates.length,Number(params.get("prefixPage")),5);
    const start=(meta.page-1)*meta.pageSize;
    suggestions={...meta,rows:candidates.slice(start,start+meta.pageSize)};
  }
  const allowed = await resolveAllowedHostOptions(prisma);
  return Response.json({systems,resources,links,monitorHosts:allowed.hosts,apiGroups:[...apiGroups.values()],count:logicalRows.size,unassigned,conflicts,total:matches.length,page:current,
    suggestions,rows:matches.slice((current-1)*pageSize,current*pageSize)} satisfies Inventory,{headers:{"Cache-Control":"no-store"}});
}

const id = z.string().min(1).max(64);
const checkUrl = z.string().trim().min(1).max(2048);
const input = z.discriminatedUnion("action",[
  z.object({action:z.literal("claimPrefixes"),keys:z.array(z.string().regex(/^[a-f0-9]{64}$/)).min(1).max(5),
    target:z.union([z.object({id}).strict(),z.object({name:z.string().trim().min(1).max(100)}).strict()])}).strict(),
  z.object({action:z.literal("testCheck"),checkUrl}).strict(),
  z.object({action:z.literal("enableCheck"),id,checkUrl}).strict(),
  z.object({action:z.literal("save"),id:id.optional(),defaultAssigneeId:id.nullable().optional(),name:z.string().trim().min(1).max(100),
    accessUrl:z.string().max(2048).nullable().optional(),createCheck:z.boolean().optional(),checkUrl:checkUrl.optional(),
    owner:z.string().trim().max(100).default(""),unit:z.string().trim().max(100).default(""),
    environment:z.enum(["生产","测试","开发","其他"]),importance:z.enum(["核心","重要","一般"]),
    rules:z.array(businessRule).max(50),resources:z.array(z.string().regex(/^(agent|ssh|monitor):[\w-]{1,64}$/)).max(500)}).strict(),
  z.object({action:z.literal("remove"),id}).strict(),
  z.object({action:z.literal("assign"),endpointId:id,memberIds:z.array(id).min(1).max(64).optional(),businessId:id.nullable()}).strict(),
]);

async function testEntry(url:string) {
  const entry = parseEntry(url);
  if (!entry) return jsonError("请填写有效的 HTTP(S) 检查地址。");
  const {kind,host,port,path} = entry;
  const target = {kind,host,port,path,ifIndex:0};
  const check = monitorInput.safeParse({...target,name:"业务可用性"});
  if (!check.success) return jsonError("该地址不支持可用性检查。");
  if (!await isHostAllowed(host, prisma)) return jsonError("该主机不在已纳管资产或监控授权范围内。",403);
  const where = {kind_host_port_path_ifIndex:target};
  const match = await prisma.serviceMonitor.findUnique({where,select:{paused:true}});
  if (match?.paused) return jsonError("该检查已暂停，请在「服务监控」中确认后恢复。",409);
  const {ok,message,ms,metrics} = await checkService({...check.data,sealed:null},{db:prisma,skipAuthCheck:true});
  return {where,target,result:{ok,message,ms,status:metrics.status,existing:!!match}};
}

export async function POST(req:Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json")) return jsonError("请从管理控制台操作。",403);
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed = input.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查系统名称和匹配规则。域名或 IP 不含协议和端口，路径以 / 开头，每条规则至少填写一项。");
  const data = parsed.data;
  let targetId:string;
  try {
    if (data.action==="testCheck") {
      const check = await testEntry(data.checkUrl);
      return check instanceof Response ? check : Response.json(check.result);
    }
    if (data.action==="claimPrefixes") {
      const target=data.target;
      const saved=await prisma.$transaction(async tx=>{
        const systems=await tx.businessSystem.findMany({select:{id:true,rules:true}});
        const bySystem=new Map(systems.map(s=>[s.id,z.array(businessRule).parse(s.rules)]));
        const existing=[...bySystem.values()].flat();
        // Rebuild the preview inside the write transaction. The client never supplies rules.
        const selected=suggestPrefixes(await businessEndpoints(tx),existing).filter(s=>data.keys.includes(s.key));
        if (selected.length!==data.keys.length) return jsonError("待认领范围已变化，请刷新后重新选择。",409);
        const rules=selected.map(s=>s.rule);
        if ("name" in target) return tx.businessSystem.create({select:{id:true},
          data:{name:target.name,owner:"",unit:"",environment:"生产",importance:"一般",rules}});
        const current=bySystem.get(target.id);
        if (!current) return jsonError("业务系统已变更，请刷新。",409);
        const combined=[...current,...rules];
        if (combined.length>50) return jsonError("该业务最多可设置 50 条匹配规则。");
        return tx.businessSystem.update({where:{id:target.id},data:{rules:combined},select:{id:true}});
      },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable});
      if (saved instanceof Response) return saved;
      targetId=saved.id;
    } else if (data.action==="save" || data.action==="enableCheck") {
      if (data.action==="save") {
        const ids=[...new Set(data.resources.filter(key=>key.startsWith("monitor:")).map(key=>key.slice(8)))];
        if (ids.length && await prisma.serviceMonitor.count({where:{id:{in:ids},kind:{in:enabledMonitorKinds}}})!==ids.length)
          return jsonError("监控目标不存在或类型已停用，请刷新后重新选择。");
      }
      const entry = data.action==="save" && data.accessUrl ? parseEntry(data.accessUrl) : null;
      if (data.action==="save" && data.accessUrl && !entry) return jsonError("请填写不含账号、参数和片段的 HTTP(S) 地址。");
      const check = data.action==="enableCheck" || data.createCheck ? await testEntry(data.checkUrl ?? entry?.url ?? "") : null;
      if (check instanceof Response) return check;
      if (check && !check.result.ok) return jsonError("检查未通过，请核对地址后重试（"+check.result.message+"）。");
      const saved = await prisma.$transaction(async tx=>{
        if(data.action==="save" && data.defaultAssigneeId && data.defaultAssigneeId!=="admin"){
          await tx.$executeRaw`SELECT pg_advisory_xact_lock(1868786796, 2)`;
          if(!data.id || !await tx.incidentMember.count({where:{id:data.defaultAssigneeId,enabled:true,
            accountType:"collaborator",businessIds:{has:data.id}}}))return jsonError("默认处理人没有该业务权限，请重新选择。");
        }
        let monitorId:string|undefined;
        if (check) {
          const business = data.action==="save" ? data : await tx.businessSystem.findUniqueOrThrow({where:{id:data.id},select:{name:true}});
          const monitor=await tx.serviceMonitor.upsert({where:check.where,create:{...check.target,name:business.name.slice(0,92)+" 可用性"},
            update:{},select:{id:true,paused:true}});
          if (monitor.paused) return null;
          monitorId = monitor.id;
        }
        if (data.action==="enableCheck") return tx.businessSystem.update({where:{id:data.id},
          data:{monitors:{connect:{id:monitorId}}},select:{id:true}});
        const {id:systemId,action,resources,accessUrl,createCheck,checkUrl,...fields} = data;
        const keys = new Set(resources);
        if (monitorId) keys.add("monitor:"+monitorId);
        const links = (kind:string)=>{
          const refs = [...keys].filter(k=>k.startsWith(kind+":")).map(k=>({id:k.split(":")[1]}));
          return systemId?{set:refs}:{connect:refs};
        };
        const values = {...fields,accessUrl:entry?entry.url:accessUrl,agents:links("agent"),devices:links("ssh"),monitors:links("monitor")};
        return systemId ? tx.businessSystem.update({where:{id:systemId},data:values,select:{id:true}})
          : tx.businessSystem.create({data:values,select:{id:true}});
      });
      if(saved instanceof Response)return saved;
      if (!saved) return jsonError("该检查已暂停，请刷新后重试。",409);
      targetId = saved.id;
    } else if (data.action==="assign") {
      const ids=data.memberIds ?? [data.endpointId];
      if (data.memberIds) {
        const peers=await apiPeers(prisma,data.endpointId);
        if (!ids.includes(data.endpointId) || ids.some(item=>!peers.includes(item))) return jsonError("接口映射已变化，请刷新",409);
      }
      const changed = await prisma.apiEndpoint.updateMany({where:{id:{in:ids},resourceKind:"api",asset:{inventoryExcluded:false}},data:{businessId:data.businessId}});
      if (!changed.count) return jsonError("接口不存在",404);
      targetId = data.endpointId;
    } else {
      await prisma.$transaction(async tx=>{
        const nodes=await tx.agentNode.findMany({where:{mode:"unified",status:"active",
          collectionPolicy:{path:["reporting","businessIds"],array_contains:[data.id]}},select:{id:true,collectionPolicy:true}});
        const catalog=nodes.length?await reportingCatalog(tx):[];
        for(const node of nodes){
          const old=reportingConfig(node.collectionPolicy);
          if(!old?.businessIds.includes(data.id))continue;
          const businessIds=old.businessIds.filter(id=>id!==data.id);
          // Only shrink an exact prior grant. Changed scopes must still be reapproved.
          const valid=approval(catalog,old.businessIds)?.fingerprint===old.fingerprint;
          const fingerprint=valid?approval(catalog,businessIds)?.fingerprint??"":"";
          const reporting={businessIds,fingerprint,revision:randomUUID(),
            passive:old.passive&&!!businessIds.length,packets:old.packets&&!!businessIds.length};
          await tx.agentNode.update({where:{id:node.id},data:{
            collectionPolicy:{...node.collectionPolicy as Prisma.JsonObject,reporting},
            ...(!reporting.packets?{samplePackets:false}:{})}});
          if(fingerprint&&reporting.packets){
            const routes=await activeRoutes(tx,node.id,node.collectionPolicy,old.revision);
            await tx.proxyRoute.updateMany({where:{agentId:node.id,businessId:{in:businessIds},
              id:{in:routes.filter(r=>r.approved).map(r=>r.id)},packetRevision:old.revision},data:{packetRevision:reporting.revision}});
          }
          await tx.auditLog.create({data:{actor:auth.username,action:"agent.reporting",targetType:"agent",
            targetId:node.id,detailJson:{...reporting,removedBusinessId:data.id}}});
        }
        await tx.businessSystem.delete({where:{id:data.id}});
      },{isolationLevel:"Serializable"});
      targetId = data.id;
    }
  } catch(e) {
    if (e instanceof Prisma.PrismaClientKnownRequestError) {
      if (e.code==="P2034" && (data.action==="claimPrefixes"||data.action==="remove")) return jsonError("业务归属正在变化，请刷新后重试。",409);
      if (e.code==="P2002") return jsonError(e.meta?.modelName==="ServiceMonitor"
        ? "该检查已存在，请刷新后关联现有检查。" : "业务系统名称已存在",409);
      if (["P2025","P2003","P2018"].includes(e.code)) return jsonError("系统或资源已变更，请刷新后重试",409);
    }
    throw e;
  }
  lastHealth = undefined;
  await writeAuditLog({actor:auth.username,action:"business."+data.action,targetType:data.action==="assign"?"apiEndpoint":"businessSystem",
    targetId,detailJson:data.action==="assign"?{businessId:data.businessId}:data.action==="save"?{createCheck:!!data.createCheck}:
      data.action==="claimPrefixes"?{prefixCount:data.keys.length,created:"name" in data.target}:{}});
  return Response.json({ok:true,id:targetId});
}
