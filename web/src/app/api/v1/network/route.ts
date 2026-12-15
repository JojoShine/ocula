import { readFile } from "node:fs/promises";
import { NextResponse } from "next/server";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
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

type Traffic = { bucket: number; requests: number; bytes: number; known: number; client: number; server: number };
export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const hours = Number(new URL(req.url).searchParams.get("hours") || 1);
  if (![1,24,168].includes(hours)) return jsonError("时间范围无效");
  const agentId = process.env.OCULA_NETWORK_AGENT_ID;
  if (!agentId) return NextResponse.json({ configured: false });
  const agent = await prisma.agentNode.findUnique({ where: { id: agentId },
    select: { name:true, lastHeartbeatAt:true, status:true, mode:true } });
  if (!agent || agent.status !== "active" || agent.mode !== "sniff") return jsonError("未绑定有效的本机实时探针", 409);

  const end = Date.now();
  const start = end - hours*3600000;
  const count = hours === 1 ? 60 : hours === 24 ? 96 : 84;
  const step = (end-start)/count;
  const days = Array.from({ length:Math.floor(end/86400000)-Math.floor(start/86400000)+1 },
    (_,i) => samplesForDay(start+i*86400000));
  const [source, traffic, top] = await Promise.all([
    Promise.all(days),
    prisma.$queryRaw<Traffic[]>`
      SELECT floor(extract(epoch FROM ("occurredAt" - ${new Date(start)}::timestamp))*1000 / ${step})::int AS bucket,
        count(*)::int AS requests, sum(bytes)::float8 AS bytes, count("httpStatus")::int AS known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 400 AND 499)::int AS client,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int AS server
      FROM "ApiVisit" WHERE "agentId"=${agentId} AND "occurredAt" >= ${new Date(start)} AND "occurredAt" < ${new Date(end)}
      GROUP BY 1`,
    prisma.$queryRaw<{host:string;requests:number;bytes:number}[]>`
      SELECT a.host, count(*)::int AS requests, sum(v.bytes)::float8 AS bytes
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      WHERE v."agentId"=${agentId} AND v."occurredAt" >= ${new Date(start)} AND v."occurredAt" < ${new Date(end)}
      AND NOT a."inventoryExcluded" GROUP BY a.host ORDER BY bytes DESC, a.host LIMIT 5`,
  ]);
  const samples = source.flat();
  const net = summarize(samples,start,end,count);
  const last = samples.at(-1);
  const byTime = new Map(traffic.map(t=>[t.bucket,t]));
  const points = net.points.map((p,i)=>({ ...p, ...(byTime.get(i) ?? {requests:0,bytes:0,known:0,client:0,server:0}) }));
  return NextResponse.json({ configured:true, name:agent.name, heartbeat:agent.lastHeartbeatAt, end, step,
    device:last?.[2] ?? null, lastSeen:last?.[0] ?? null, ...net, points, top }, { headers: { "Cache-Control":"private, no-store" } });
}
