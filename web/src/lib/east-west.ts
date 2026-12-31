import type { EastWestPolicy, Prisma } from "@prisma/client";
import { day,step } from "./baseline-rules";
import { egressScope } from "./egress-scope";
import { activeMarks,peerBusiness,peerInfo } from "./traffic-marks";
import { routeKey } from "./traffic-insights";

type DB=Prisma.TransactionClient;
type Link={
  agentId:string;subject:string;remote:string;protocol:string;port:number;
  at:Date;first:Date;process:string|null;domain:string|null;tx:number;rx:number;peak:number;groups:number;
};
type Coverage={agentId:string;windows:number;incomplete:number;latest:Date;start:Date|null;ready:Date|null};
type Baseline={agentId:string;subject:string;pending:number;learned:number;last:Date|null;reason:string|null};
type Business={id:string;name:string};
function single(items:Business[]){
  const unique=new Map(items.map(b=>[b.id,b.name]));
  return unique.size===1?items[0]:undefined;
}
export function newTargets(rows:Pick<Link,"agentId"|"first"|"remote"|"subject"|"port">[],coverage:Coverage[],from:number){
  const nodes=new Map(coverage.map(c=>[c.agentId,c]));
  const ips=new Map<string,Set<string>>(),ports=new Map<string,Set<number>>();
  const fresh=new Map<string,{targets:Set<string>;services:Set<number>}>();
  const firstIp=new Map<string,number>();
  for(const r of rows){
    const key=r.agentId+"/"+r.remote;
    firstIp.set(key,Math.min(firstIp.get(key)??Infinity,+r.first));
  }
  for(const r of rows){
    const node=nodes.get(r.agentId);
    if(!node?.start||!node.ready||+r.first<+node.ready||+r.first<from||+r.first<+node.start+day)continue;
    const bucket=Math.floor(+r.first/step),key=r.agentId+"/"+bucket;
    const targets=ips.get(key)??new Set<string>(),services=ports.get(key+"/"+r.remote)??new Set<number>();
    if(Math.floor(firstIp.get(r.agentId+"/"+r.remote)!/step)===bucket)targets.add(r.remote);
    services.add(r.port);
    ips.set(key,targets);ports.set(key+"/"+r.remote,services);
    fresh.set(routeKey(r),{targets,services});
  }
  return fresh;
}

// Rebuild both the live and historical views from retained initiator samples.
// Keep the seven-day lookback for first sightings even on a shorter display range.
export async function eastWestSnapshot(db:DB,days:1|7,now=Date.now()){
  const start=new Date(now-7*day),from=new Date(now-days*day),end=new Date(now);
  const [scope,rules,agents,devices,businesses,coverage]=await Promise.all([
    egressScope(db),activeMarks(db),
    db.agentNode.findMany({where:{status:"active",mode:"unified"},select:{id:true,name:true,hostTags:true,
      businesses:{select:{id:true,name:true}},_count:{select:{proxyRoutes:true,guardBindings:true}}}}),
    db.sshDevice.findMany({where:{paused:false},select:{host:true,name:true,hostTags:true,businesses:{select:{id:true,name:true}}}}),
    db.businessSystem.findMany({select:{id:true,name:true}}),
    db.$queryRaw<(Coverage&{ip:string|null})[]>`SELECT n.id AS "agentId",n."statsJson"#>>'{host,interfaceIp}' AS ip,
        min(f.at) AS start,max(f.at) AS latest,(array_agg(DISTINCT date_trunc('hour',f.at) ORDER BY date_trunc('hour',f.at)))[24] AS ready,
        count(f.at) FILTER(WHERE f.at>=${from})::int AS windows,
        count(f.at) FILTER(WHERE f.at>=${from} AND (f.skipped>0 OR f.omitted>0))::int AS incomplete
      FROM "AgentNode" n LEFT JOIN "FlowWindow" f ON f."agentId"=n.id AND f.at BETWEEN ${start} AND ${end}
      WHERE n.status='active' AND n.mode='unified' GROUP BY n.id`,
  ]);
  const active=new Set(agents.map(a=>a.id)),names=new Map(businesses.map(b=>[b.id,b.name]));
  const inventory=new Map<string,Business[]>(),gateways=new Set<string>();
  for(const d of devices){
    inventory.set(d.host,[...inventory.get(d.host)??[],...d.businesses]);
    if(/网关|\bgateway\b/i.test([d.name,...d.hostTags].join(" ")))gateways.add(d.host);
  }
  const nodes=agents.map(a=>{
    const c=coverage.find(n=>n.agentId===a.id);
    const ip=c?.ip;
    if(ip)inventory.set(ip,[...inventory.get(ip)??[],...a.businesses]);
    return {id:a.id,name:a.name,ip,windows:c?.windows??0,incomplete:c?.incomplete??0,
      last:c?.latest?.toISOString()??null,gateway:!!(a._count.proxyRoutes||a._count.guardBindings||
        ip&&gateways.has(ip)||/网关|\bgateway\b/i.test([a.name,...a.hostTags].join(" ")))};
  });
  const observed=new Set(nodes.filter(n=>n.windows>0).map(n=>n.ip));
  const missing=devices.filter(d=>!observed.has(d.host)).map(d=>({name:d.name,host:d.host}));
  const [links,bases]=await Promise.all([
    db.$queryRaw<Link[]>`WITH buckets AS (
      SELECT e."agentId",e.subject,e.remote,e.port,e.protocol,date_bin('5 minutes',e.at,timestamp '2000-01-01') bucket,
        min(e.first) AS first,max(e.at) AS at,sum(e.tx) FILTER(WHERE e.at>=${from}) AS tx,
        sum(e.rx) FILTER(WHERE e.at>=${from}) AS rx,sum(e.groups) FILTER(WHERE e.at>=${from}) AS groups,
        min(coalesce(e.process,'')) FILTER(WHERE e.at>=${from}) pmin,max(e.process) FILTER(WHERE e.at>=${from}) pmax,
        min(coalesce(e.domain,'')) FILTER(WHERE e.at>=${from}) dmin,max(e.domain) FILTER(WHERE e.at>=${from}) dmax
      FROM "EgressSample" e WHERE e.at BETWEEN ${start} AND ${end} AND e."agentId"=ANY(${[...active]}::text[])
        AND ${scope.sql} GROUP BY 1,2,3,4,5,6)
      SELECT "agentId",subject,remote,port,protocol,min(first) AS first,max(at) AS at,
        CASE WHEN min(pmin)=max(pmax) THEN min(pmin) END AS process,
        CASE WHEN min(dmin)=max(dmax) THEN min(dmin) END AS domain,
        sum(tx)::float8 tx,sum(rx)::float8 rx,max(tx)::float8 peak,sum(groups)::float8 groups
      FROM buckets GROUP BY 1,2,3,4,5`,
    db.$queryRaw<Baseline[]>`SELECT o."agentId",o.subject,count(*) FILTER(WHERE s.decision='pending')::int pending,
        count(*) FILTER(WHERE s.decision IN ('ready','normal'))::int learned,
        max(s.at) FILTER(WHERE s.decision='pending') AS last,
        (array_agg(s.reasons[1] ORDER BY s.at DESC) FILTER(WHERE s.decision='pending'))[1] AS reason
      FROM "BaselineObject" o JOIN "BaselineSample" s ON o.id=s."objectId"
      WHERE o.kind='network' AND o.zone='内网' AND s.at BETWEEN date_bin('5 minutes',${from}::timestamp,timestamp '2000-01-01') AND ${end}
        AND NOT EXISTS (SELECT FROM "BaselineRecheck" q WHERE q."agentId"=o."agentId" AND q.at=s.at AND q.scope='network')
      GROUP BY 1,2`,
  ]);
  const reference=new Map(bases.map(b=>[routeKey(b),b]));
  const internal=links.flatMap(r=>{
    const info=peerInfo(rules,r);
    if(!info.internal)return [];
    const owner=peerBusiness(rules,r,active,info);
    const targets=inventory.get(r.remote)??[];
    const bound=single(targets);
    const conflict=owner?.origin==="conflict"||(!owner&&targets.length>0&&!bound)||
      !!(owner?.origin==="shared"&&bound&&owner.businessId!==bound.id);
    const targetId=conflict?undefined:owner?.businessId??bound?.id;
    return [{...r,targetId,target:targetId?names.get(targetId):undefined,
      ownership:conflict?"归属冲突":owner?.origin==="shared"?"跨节点参考":owner?"本节点标记":bound?"资产绑定":"待标记",
      service:info.mark?.service||info.mark?.name,watch:info.mark?.trust==="watch"}];
  });
  const fresh=newTargets(internal,coverage,+from);
  const rows=internal.filter(r=>r.at>=from).map(r=>{
    const node=nodes.find(n=>n.id===r.agentId)!;
    const source=single(inventory.get(node.ip??"")??agents.find(a=>a.id===node.id)!.businesses);
    const gateway=node.gateway||/^(nginx|haproxy|envoy|traefik)$/i.test(r.process??"");
    const key=routeKey(r),base=reference.get(key),first=fresh.get(key);
    const cross=!!(!gateway&&source&&r.target&&source.id!==r.targetId);
    return {...r,at:r.at.toISOString(),first:r.first.toISOString(),node:node.name,ip:node.ip,source:source?.name,gateway,cross,
      fresh:!!first,fanout:first&&first.targets.has(r.remote)?first.targets.size:0,ports:first?.services.size??0,
      pending:base?.pending??0,learned:base?.learned??0,reason:base?.reason,lastDeviation:base?.last?.toISOString()};
  });
  return {rows,nodes,missing,now,days};
}
export type Snapshot=Awaited<ReturnType<typeof eastWestSnapshot>>;

type Relation=Snapshot["rows"][number];
export type Filter="all"|"new"|"cross"|"gateway"|"internal"|"unbound"|"deviation"|"fanout"|"allow"|"review"|"deny";
export type View="overview"|"graph"|"links"|"alerts"|"policy"|"coverage";
export function evaluateRelation(r:Relation,policy?:EastWestPolicy){
  const decision=policy?.decision??"review";
  const violated=decision==="deny"&&!!policy&&Date.parse(r.at)>+policy.updatedAt;
  const reasons:string[]=[];
  if(violated)reasons.push("设为禁止后仍有通信");
  if(r.fanout>=8)reasons.push("5 分钟内首次连接 "+r.fanout+" 个内网地址");
  if(r.ports>=8)reasons.push("5 分钟内首次连接同一地址的 "+r.ports+" 个端口");
  if(r.pending)reasons.push(r.pending+" 个基线偏离窗口待核实");
  if(r.watch)reasons.push("已标记持续关注");
  if(r.ownership==="归属冲突")reasons.push("目标归属冲突");
  if(decision!=="allow"){
    if(r.cross)reasons.push("跨业务访问待确认");
    if(r.fresh)reasons.push("保留期内新增关系");
  }
  const priority=violated?4:r.fanout>=8||r.ports>=8?3:r.pending||r.watch?2:reasons.length?1:0;
  return {...r,decision,violated,reasons,priority,note:policy?.note,revision:policy?.revision??0,updated:policy?.updatedAt.toISOString()};
}

export function eastWestPage(snapshot:Snapshot,policies:EastWestPolicy[],params:{
  view:View;filter:Filter;q:string;page:number;edge:string;
}){
  const {view,filter,page,edge}=params,q=params.q.toLowerCase();
  const saved=new Map(policies.map(p=>[routeKey(p),p]));
  const all=snapshot.rows.map(r=>evaluateRelation(r,saved.get(routeKey(r))));
  const summary={
    links:all.length,targets:new Set(all.map(r=>r.remote)).size,services:new Set(all.map(r=>r.subject)).size,
    alerts:all.filter(r=>r.priority).length,unbound:all.filter(r=>!r.target).length,
    tx:all.reduce((n,r)=>n+r.tx,0),rx:all.reduce((n,r)=>n+r.rx,0),
    reporting:snapshot.nodes.filter(n=>n.windows).length,nodes:snapshot.nodes.length,missing:snapshot.missing.length,
    new:all.filter(r=>r.fresh).length,cross:all.filter(r=>r.cross).length,gateway:all.filter(r=>r.gateway).length,
    deviation:all.filter(r=>r.pending).length,fanout:all.filter(r=>r.fanout>=8||r.ports>=8).length,
    violations:all.filter(r=>r.violated).length,shared:all.filter(r=>r.ownership==="跨节点参考").length,
  };
  const edgeKey=(r:Relation)=>JSON.stringify([r.agentId,r.gateway,r.targetId??r.remote]);
  const matches=(r:typeof all[number])=>{
    switch(filter){
      case "all":return true;
      case "new":return r.fresh;
      case "cross":return r.cross;
      case "gateway":return r.gateway;
      case "internal":return !r.gateway;
      case "unbound":return !r.target;
      case "deviation":return r.pending>0;
      case "fanout":return r.fanout>=8||r.ports>=8;
      default:return r.decision===filter;
    }
  };
  const list=all.filter(r=>(!edge||edgeKey(r)===edge)&&matches(r)&&
    [r.source,r.ip,r.node,r.target,r.remote,r.subject,r.process,r.domain,r.service,r.ownership].join(" ").toLowerCase().includes(q)&&
    (view!=="alerts"||r.priority));
  list.sort((a,b)=>(view==="links"||view==="graph"?0:b.priority-a.priority)||
    (view==="policy"?b.revision-a.revision:0)||b.tx+b.rx-a.tx-a.rx||routeKey(a).localeCompare(routeKey(b)));
  const groups=new Map<string,{key:string;node:string;source?:string;target:string;gateway:boolean;alerts:number;
    links:number;tx:number;rx:number;services:string[]}>();
  if(view==="graph")for(const r of list){
    const key=edgeKey(r);
    const g=groups.get(key)??{key,node:r.node,source:r.source,target:r.target??r.remote,gateway:r.gateway,
      alerts:0,links:0,tx:0,rx:0,services:[] as string[]};
    g.links++;g.tx+=r.tx;g.rx+=r.rx;
    if(r.priority)g.alerts++;
    if(g.services.length<3)g.services.push(r.remote+" · "+r.protocol+" "+r.port);
    groups.set(key,g);
  }
  const graph=[...groups.values()].sort((a,b)=>b.tx+b.rx-a.tx-a.rx);
  const coverage=view==="coverage"?[
    ...snapshot.nodes.map(n=>({agentId:n.id,name:n.name,host:n.ip,windows:n.windows,last:n.last,incomplete:n.incomplete,ssh:false})),
    ...snapshot.missing.map(n=>({...n,agentId:"",windows:0,last:null,incomplete:0,ssh:true})),
  ].filter(n=>(n.name+" "+n.host).toLowerCase().includes(q)):[];
  const slice=<T>(v:T[])=>v.slice((page-1)*12,page*12);
  return {summary,now:snapshot.now,rows:view==="graph"||view==="coverage"?[]:slice(list),graph:slice(graph),
    coverage:slice(coverage),total:view==="graph"?graph.length:view==="coverage"?coverage.length:list.length};
}
export type EastWestPage=ReturnType<typeof eastWestPage>;
