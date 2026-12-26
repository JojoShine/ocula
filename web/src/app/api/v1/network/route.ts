import {businessVisit} from "@/lib/health-checks";
import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { readFile } from "node:fs/promises";
import { NextResponse } from "next/server";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import { hostSnapshot } from "@/lib/host-metrics";
import { parseSamples, summarize } from "@/lib/network";

async function samplesForDay(ms: number) {
  const day = new Date(ms).toISOString().slice(0, 10);
  try {
    return parseSamples(await readFile(`/run/ocula-network/${day}.jsonl`, "utf8"));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw e;
  }
}

// Heartbeats report bytes per second. Aggregate on the database so a week of
// samples does not need to be transferred, and never interpolate across outages.
async function agentNetwork(agentId:string, start:number, end:number, count:number) {
  const width=(end-start)/count;
  const buckets=await prisma.$queryRaw<{bucket:number; seconds:number; rx:number; tx:number}[]>`
    WITH samples AS (
      SELECT "at", "rxBps", "txBps", lag("at") OVER (ORDER BY "at") AS prev
      FROM "HostSample" WHERE "agentId"=${agentId}
      AND "at" >= ${new Date(start-150000)} AND "at" <= ${new Date(end)}
    ), intervals AS (
      SELECT "rxBps", "txBps", extract(epoch FROM (greatest(prev,${new Date(start)}) - ${new Date(start)}::timestamp))*1000 AS a,
        extract(epoch FROM ("at" - ${new Date(start)}::timestamp))*1000 AS b
      FROM samples WHERE "at" > ${new Date(start)} AND "at"-prev <= interval '150 seconds'
      AND "rxBps" IS NOT NULL AND "txBps" IS NOT NULL
    ), parts AS (
      SELECT i, "rxBps", "txBps", (least(b,(i+1)*${width})-greatest(a,i*${width}))/1000 AS duration
      FROM intervals CROSS JOIN LATERAL generate_series(floor(a/${width})::int,ceil(b/${width})::int-1) AS i
    )
    SELECT i AS bucket, sum(duration)::float8 AS seconds, sum(duration*"rxBps")::float8 AS rx,
      sum(duration*"txBps")::float8 AS tx FROM parts GROUP BY i`;
  const last=await prisma.hostSample.findFirst({where:{agentId,at:{gte:new Date(start),lte:new Date(end)}},
    orderBy:{at:"desc"},select:{at:true,rxBps:true,txBps:true}});
  const latest=last && end-(+last.at)<=150000 && last.rxBps!==null && last.txBps!==null
    ? {at:+last.at,rxBps:last.rxBps*8,txBps:last.txBps*8} : null;
  const rows=new Map(buckets.map(row=>[row.bucket,row]));
  const sum=(k:"seconds"|"rx"|"tx")=>buckets.reduce((n,b)=>n+b[k],0);
  return {latest,lastSeen:last?+last.at:null,seconds:sum("seconds"),rx:Math.round(sum("rx")),tx:Math.round(sum("tx")),
    drops:null,errors:null,points:Array.from({length:count},(_,i)=>{
      const row=rows.get(i);
      return {time:start+i*width,rxBps:row?.seconds?row.rx*8/row.seconds:null,txBps:row?.seconds?row.tx*8/row.seconds:null};
    })};
}

async function localNetwork(start:number,end:number,count:number) {
  const days=Array.from({length:Math.floor(end/86400000)-Math.floor(start/86400000)+1},
    (_,i)=>samplesForDay(start+i*86400000));
  const samples=(await Promise.all(days)).flat();
  const last=samples.at(-1);
  return {...summarize(samples,start,end,count),device:last?.[2]??null,lastSeen:last?.[0]??null};
}

type Traffic = { bucket: number; requests: number; bytes: number; known: number; client: number; server: number };
export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const hours = Number(new URL(req.url).searchParams.get("hours") || 1);
  if (![1,24,168].includes(hours)) return jsonError("时间范围无效");
  const bound=process.env.OCULA_NETWORK_AGENT_ID;
  const nodes=await prisma.agentNode.findMany({where:{status:"active",OR:[
    {mode:"unified"},...(bound?[{id:bound,mode:"sniff"}]:[]),
  ]},select:{id:true,name:true,mode:true},orderBy:[{name:"asc"},{id:"asc"}]});
  const selected=new URL(req.url).searchParams.get("agentId");
  const agentId=selected || nodes.find(n=>n.id===bound)?.id || nodes[0]?.id;
  if (!agentId) return NextResponse.json({ configured: false });
  if (!nodes.some(n=>n.id===agentId)) return jsonError("采集节点不可用",409);
  const agent=await prisma.agentNode.findUnique({where:{id:agentId,status:"active"},
    select:{name:true,mode:true,lastHeartbeatAt:true,statsJson:true,flowEpoch:true,flowDNS:true,flowProcess:true}});
  if (!agent) return jsonError("采集节点不可用",409);
  const host=hostSnapshot({host:(agent.statsJson as Record<string,unknown>|null)?.host});
  const end = Date.now();
  const start = end - hours*3600000;
  const count = hours === 1 ? 60 : hours === 24 ? 96 : 84;
  const step = (end-start)/count;
  const pairs=await serverErrorPairs(prisma,new Date(start),new Date(end),agentId);
  const [net, traffic, top, flows] = await Promise.all([
    agent.mode==="unified" ? agentNetwork(agentId,start,end,count).then(n=>({...n,device:host?.interface||null}))
      : localNetwork(start,end,count),
    prisma.$queryRaw<Traffic[]>`
      SELECT floor(extract(epoch FROM ("occurredAt" - ${new Date(start)}::timestamp))*1000 / ${step})::int AS bucket,
        count(*)::int AS requests, sum(bytes)::float8 AS bytes, count("httpStatus")::int AS known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 400 AND 499)::int AS client,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int AS server
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId"
      JOIN "Asset" a ON a.id=e."assetId" WHERE ${businessVisit} AND e."resourceKind"='api' AND NOT a."inventoryExcluded" AND v."agentId"=${agentId} AND "occurredAt" >= ${new Date(start)} AND "occurredAt" < ${new Date(end)} ${countedErrors(pairs)}
      GROUP BY 1`,
    prisma.$queryRaw<{host:string;requests:number;bytes:number}[]>`
      SELECT a.host, count(*)::int AS requests, sum(v.bytes)::float8 AS bytes
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      WHERE ${businessVisit} AND v."agentId"=${agentId} AND v."occurredAt" >= ${new Date(start)} AND v."occurredAt" < ${new Date(end)}
      AND NOT a."inventoryExcluded" AND e."resourceKind"='api' GROUP BY a.host ORDER BY bytes DESC, a.host LIMIT 5`,
    prisma.flowWindow.aggregate({where:{agentId,at:{gt:new Date(start),lte:new Date(end)}},
      _count:true,_sum:{tx:true,rx:true,skipped:true,omitted:true},_max:{at:true}}),
  ]);
  const byTime = new Map(traffic.map(t=>[t.bucket,t]));
  const points = net.points.map((p,i)=>({ ...p, ...(byTime.get(i) ?? {requests:0,bytes:0,known:0,client:0,server:0}) }));
  return NextResponse.json({ configured:true, name:agent.name, heartbeat:agent.lastHeartbeatAt, end, step,
    agentId,nodes,...net, points, top,
    ...(agent.mode==="unified" && {flows:{enabled:!!agent.flowEpoch,flowDNS:agent.flowDNS,flowProcess:agent.flowProcess,windows:flows._count,
      tx:flows._count?Number(flows._sum.tx):null,rx:flows._count?Number(flows._sum.rx):null,
      skipped:Number(flows._sum.skipped),omitted:flows._sum.omitted??0,last:flows._max.at}}) }, { headers: { "Cache-Control":"private, no-store" } });
}
