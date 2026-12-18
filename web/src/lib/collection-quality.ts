import { z } from "zod";
import prisma from "./prisma";
import { sourceStats, COLLECTION_STATUS } from "./agent-log-sources";
import { moduleStatus } from "./agent-policy";
import { trafficCollector } from "./business-collectors";
import { businessEndpoints } from "./business-traffic";
import { assignEndpoint, type BusinessRule } from "./business";
import { freshHost } from "./host-metrics";

type Counts={total:number;network:number;logs:number;both:number;ip:number;proxy:number;peer:number;reported:number;
  identity:number;identityUnknown:number;ua:number;uaUnknown:number;status:number;normal:number;
  bot:number;scanner:number;partner:number;automation:number;user:number;internal:number;scheduled:number;health:number;unknown:number;future:number};
const stats=z.object({droppedCount:z.number(),failedBatches:z.number(),queued:z.number()});

export async function collectionQuality(id:string,page:number,now=Date.now()){
  const systems=await prisma.businessSystem.findMany({select:{id:true,rules:true}});
  const rules=systems.map(s=>({...s,rules:s.rules as BusinessRule[]}));
  const system=rules.find(s=>s.id===id);
  if(!system)return null;
  const at=new Date(now),since=new Date(now-86400000);
  const [linked,all]=await Promise.all([
    prisma.businessSystem.findUniqueOrThrow({where:{id},select:{agents:{select:{id:true}},
      monitors:{select:{kind:true,host:true,port:true,paused:true}},
      devices:{select:{name:true,sampledAt:true,lastError:true,paused:true}}}}),
    businessEndpoints(prisma,now),
  ]);
  const endpoints=all.filter(e=>assignEndpoint(e,rules).id===id);
  const ids=endpoints.map(e=>e.id);
  const agentIds=[...new Set([...linked.agents.map(a=>a.id),...endpoints.flatMap(e=>[...e.observed??[],...e.routed??[]])])];
  const [nodes,[counts],ports]=await Promise.all([
    prisma.agentNode.findMany({where:{id:{in:agentIds}},select:{name:true,id:true,mode:true,status:true,lastHeartbeatAt:true,statsJson:true}}),
    prisma.$queryRaw<Counts[]>`
      WITH samples AS (SELECT *, 'network'=ANY("observedBy") net,
        EXISTS (SELECT FROM unnest("observedBy") s WHERE s LIKE 'log:%') log
        FROM "ApiVisit" WHERE "endpointId"=ANY(${ids}::text[]) AND "occurredAt">${since} AND "occurredAt"<=${at})
      SELECT count(*)::int total,count(*) FILTER(WHERE net)::int network,count(*) FILTER(WHERE log)::int logs,
        count(*) FILTER(WHERE net AND log)::int both,count(ip)::int ip,
        count(*) FILTER(WHERE "sourceBasis"='proxy')::int proxy,count(*) FILTER(WHERE "sourceBasis"='peer')::int peer,
        count(*) FILTER(WHERE "sourceBasis"='reported')::int reported,
        count(*) FILTER(WHERE "identitySeen")::int identity,count(*) FILTER(WHERE "identitySeen" IS NULL)::int "identityUnknown",
        count(*) FILTER(WHERE "uaSeen")::int ua,count(*) FILTER(WHERE "uaSeen" IS NULL)::int "uaUnknown",
        count("httpStatus")::int status,count(*) FILTER(WHERE learnable AND alerts='[]'::jsonb)::int normal,
        count(*) FILTER(WHERE "trafficClass"='user')::int "user",count(*) FILTER(WHERE "trafficClass"='internal')::int internal,
        count(*) FILTER(WHERE "trafficClass"='scheduled')::int scheduled,count(*) FILTER(WHERE "trafficClass"='health')::int health,
        count(*) FILTER(WHERE "trafficClass"='partner')::int partner,count(*) FILTER(WHERE "trafficClass"='automation')::int automation,
        count(*) FILTER(WHERE "trafficClass"='bot')::int bot,count(*) FILTER(WHERE "trafficClass"='scanner')::int scanner,
        count(*) FILTER(WHERE "trafficClass"='unknown')::int unknown,
        (SELECT count(*)::int FROM "ApiVisit" WHERE "endpointId"=ANY(${ids}::text[]) AND "occurredAt">${at}) AS future
      FROM samples`,
    prisma.$queryRaw<{id:string;total:number;last:Date;network:boolean;logs:boolean}[]>`
      SELECT "endpointId" id,count(*)::int total,max("occurredAt") AS last,
        bool_or('network'=ANY("observedBy")) network,bool_or(EXISTS(SELECT FROM unnest("observedBy") s WHERE s LIKE 'log:%')) logs
      FROM "ApiVisit" WHERE "endpointId"=ANY(${ids}::text[]) AND "occurredAt">${since} AND "occurredAt"<=${at} GROUP BY 1`
  ]);
  const byId=new Map(ports.map(p=>[p.id,p]));
  const known=new Set(endpoints.map(e=>e.logicalId));
  const active=new Set(endpoints.filter(e=>byId.has(e.id)).map(e=>e.logicalId));
  const observed=[...new Set(endpoints.filter(e=>byId.has(e.id)&&e.observedPort).map(e=>e.observedPort))].sort((a,b)=>a-b);
  const expected=[...new Set(system.rules.flatMap(r=>r.port?[r.port]:[]))];
  const size=10;
  const entries=endpoints.map(e=>({id:e.id,host:e.host,method:e.method,path:e.normalizedPath,port:e.observedPort,
    sample:byId.get(e.id)})).sort((a,b)=>(Number(a.sample?.last)||0)-(Number(b.sample?.last)||0));
  return {at,since,counts,known:known.size,active:active.size,observed,expected,
    total:entries.length,covered:ports.length,page,pageSize:size,items:entries.slice((page-1)*size,page*size),
    monitors:linked.monitors.filter(m=>["http","https"].includes(m.kind.toLowerCase())),
    hosts:linked.devices.map(d=>({name:d.name,state:d.paused?"已暂停":d.lastError?"采集失败":freshHost(+d.sampledAt,now)?"正常":"采样过期"})),
    nodes:nodes.map(n=>{
      const data=n.statsJson && typeof n.statsJson==="object" && !Array.isArray(n.statsJson)?n.statsJson:null;
      const modules=moduleStatus.safeParse(data?.modules).data;
      const sources=z.array(sourceStats).safeParse(data?.logCollections).data;
      return {...trafficCollector({...n,statsJson:data},now),heartbeat:n.lastHeartbeatAt,
        host:!data?.host?"无主机样本":freshHost(data.hostReceivedAt,now)?"主机采样正常":"主机采样过期",
        clockDelta:typeof data?.clockMs==="number" && typeof data.statsReceivedAt==="number" && freshHost(data.statsReceivedAt,now)
          ? Math.round((data.clockMs-data.statsReceivedAt)/1000):null,
        captured:modules?.captured,network:modules?.networkState,counters:stats.safeParse(data).data,
        logs:sources?.map(s=>({state:COLLECTION_STATUS[s.state]??"未知",skipped:s.skippedLines,failures:s.parseFailures,oversized:s.oversizedLines,retries:s.retries,confirmed:s.confirmedLines}))};
    })};
}
export type Quality=NonNullable<Awaited<ReturnType<typeof collectionQuality>>>;
