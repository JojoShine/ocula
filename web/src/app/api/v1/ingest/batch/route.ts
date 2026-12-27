import { activeRoutes } from "@/lib/proxy-routes";
import { reportingPolicy } from "@/lib/agent-reporting";
import { packetAgent,packetScope } from "@/lib/risk-packet";
import type { BusinessRule } from "@/lib/business";
import { enqueuePassive } from "@/lib/passive-http";
import { attachBusinessEvidence, businessDelivery } from "@/lib/business-evidence";
import { captureScope } from "@/lib/unified-overlap";
import { collections } from "@/lib/agent-log-sources";
import { acceptsLogs, desiredPolicy, matchesMode } from "@/lib/agent-policy";
import { gunzipSync } from "node:zlib";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { IngestBatchRequestSchema } from "@/lib/protocol";
import {requestLinks,matchLinks} from "@/lib/intel-match";
import { ingestEvents } from "@/lib/ingest";
import { ingestLogBatch } from "@/lib/ingest-log-batch";
import { jsonError, requireAgentAuth } from "@/lib/api-auth";

const MAX_COMPRESSED_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024; // 10 MB

export async function POST(req: Request) {
  const auth = await requireAgentAuth(req);
  if (!auth.ok) return auth.response;

  const contentEncoding = (req.headers.get("content-encoding") ?? "")
    .toLowerCase()
    .trim();
  const isGzip = contentEncoding
    .split(",")
    .map((v) => v.trim())
    .includes("gzip");

  let rawBytes: Buffer;
  try {
    const ab = await req.arrayBuffer();
    if (ab.byteLength > MAX_COMPRESSED_BYTES) {
      return jsonError("Request payload exceeds 10MB limit", 413);
    }
    rawBytes = Buffer.from(ab);
  } catch {
    return jsonError("Failed to read request body", 400);
  }

  let jsonText: string;
  if (isGzip) {
    try {
      const decompressed = gunzipSync(rawBytes, {
        maxOutputLength: MAX_DECOMPRESSED_BYTES,
      });
      if (decompressed.byteLength > MAX_DECOMPRESSED_BYTES) {
        return jsonError("Decompressed payload exceeds 10MB limit", 413);
      }
      jsonText = decompressed.toString("utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ERR_BUFFER_TOO_LARGE" || err instanceof RangeError) {
        return jsonError("Decompressed payload exceeds 10MB limit", 413);
      }
      return jsonError("Invalid gzip payload", 400);
    }
  } else {
    if (rawBytes.byteLength > MAX_DECOMPRESSED_BYTES) {
      return jsonError("Request payload exceeds 10MB limit", 413);
    }
    jsonText = rawBytes.toString("utf8");
  }

  let rawPayload: unknown;
  try {
    rawPayload = JSON.parse(jsonText);
  } catch {
    return jsonError("Invalid JSON payload", 400);
  }

  const vaultReady = Boolean(process.env.OCULA_VAULT_KEY?.trim());
  if (rawPayload && typeof rawPayload==="object" && "businessEvidence" in rawPayload) {
    if (auth.agent.mode!=="unified" || !desiredPolicy(auth.agent.collectionPolicy).network || !vaultReady)
      return jsonError("Business evidence unavailable",403);
    const delivery=businessDelivery.safeParse(rawPayload);
    if (!delivery.success) return jsonError("Invalid business fields",400);
    const managed=await reportingPolicy(prisma,auth.agent.collectionPolicy);
    const stored=await attachBusinessEvidence(prisma,auth.agent.id,delivery.data.businessEvidence,
      managed ? (managed.packets?managed.scopes:[]) : undefined);
    return NextResponse.json({stored},{headers:{"Cache-Control":"no-store"}});
  }
  const parsed = IngestBatchRequestSchema.safeParse(rawPayload);
  if (!parsed.success) {
    return jsonError(
      "Invalid ingest batch payload",
      400,
      parsed.error.flatten()
    );
  }

  const { logBatch, events, mode } = parsed.data;
  if (!matchesMode(auth.agent.mode, mode)) return jsonError("Agent mode mismatch", 400);
  const unified = auth.agent.mode === "unified";
  const scope = unified ? captureScope(auth.agent) : undefined;
  if (unified) {
    const policy = desiredPolicy(auth.agent.collectionPolicy);
    if (logBatch ? !policy.logs : !policy.network) return jsonError("Collection paused", 409);
    if (logBatch && !collections(auth.agent.logCollection).length) return jsonError("No verified log source",409);
    if (logBatch && events.some(e => e.ephemeralRaw)) return jsonError("Access-log batches accept no raw evidence", 400);
  }
  if (logBatch || mode === "logs" || auth.agent.mode === "logs") {
    if (!logBatch || mode !== auth.agent.mode || !acceptsLogs(auth.agent.mode)) {
      return jsonError("Access-log batches require a logs Agent and a batch receipt", 400);
    }
    const delivery = await ingestLogBatch(auth.agent.id, logBatch, events, unified, scope);
    if (delivery.status === "invalid") return jsonError("Invalid access-log metadata", 400);
    if (delivery.status === "out_of_order") return jsonError("Access-log batch is out of order", 409);
    return NextResponse.json({
      ok: true, accepted: events.length, logBatch,
      ...(delivery.status === "saved" ? { summary: delivery.summary } : {}),
    });
  }

  const attackAuditTrusted = (process.env.OCULA_ATTACK_AUDIT_AGENT_IDS ?? "").split(",")
    .some((id) => id.trim() === auth.agent.id);
  const business:{index:number;id:string;packet?:boolean}[]=[];
  const managed=unified && vaultReady ? await reportingPolicy(prisma,auth.agent.collectionPolicy) : null;
  const rules=managed ? (managed.packets?managed.scopes:[]) : unified && vaultReady && events.some(e=>e.hasPacket) && packetAgent(auth.agent.id)
    ? (await prisma.businessSystem.findMany({select:{rules:true}})).flatMap(s=>s.rules as BusinessRule[]) : [];
  const proxyRoutes=unified && events.some(e=>e.capturePort)
    ? await activeRoutes(prisma,auth.agent.id,auth.agent.collectionPolicy,managed?.packets?managed.revision:undefined) : [];
  const intelVisits=new Map<number,string>();
  const passiveVisits=new Map<number,string>();
  const summary = await ingestEvents(parsed.data.events, {
    ...(unified && vaultReady && rules.length>0 && (!managed||managed.passive) && {passiveVisits}),
    ...(unified && {intelVisits}),
    ...(proxyRoutes.length && {proxyRoutes}),
    ...(unified && vaultReady && (!managed||managed.packets) && {businessRequests:business,samplePackets:auth.agent.samplePackets}),
    ...(rules.length>0 && {packetScope:(host:string,path:string,port:number)=>packetScope(rules,host,path,port)}),
    agentId: auth.agent.id,
    ...(unified ? { unifiedSource:"network", captureScope:scope, sniffTraffic:true } : {}),
    ...(["sniff", "proxy", "mirror"].includes(auth.agent.mode) && mode === auth.agent.mode &&
      !parsed.data.agentVersion?.startsWith("nginx-log") && events.some(e => e.trafficFingerprint)
      ? { liveTraffic: true } : {}),
    ...(attackAuditTrusted ? { attackAuditTrusted } : {}),
    ...(auth.agent.mode === "sniff" && (!parsed.data.mode || parsed.data.mode === "sniff")
      ? { sniffTraffic: true }
      : {}),
  });

  const links=new Map<string,Map<string,string>>();
  for(const [index,id] of intelVisits){
    const found=requestLinks(events[index].ephemeralRaw!);
    if(found.size)links.set(id,found);
    if(links.size>=64)break;
  }
  if(links.size)void matchLinks(auth.agent.id,links).catch(()=>console.warn("Request intelligence matching failed"));

  let passiveAccepted=0;
  if (unified && vaultReady) {
    try {
      passiveAccepted=await enqueuePassive(prisma, auth.agent.id, events, rawPayload,
        managed ? (managed.passive?managed.scopes:[]) : undefined,passiveVisits)??0;
    } catch {
      // A full detector queue must not cause the Agent to replay an accepted batch.
      console.warn("Passive HTTP queue unavailable");
    }
  }

  await prisma.agentNode.update({
    where: { id: auth.agent.id },
    data: {
      lastHeartbeatAt: new Date(),
      ...(parsed.data.agentVersion ? { version: parsed.data.agentVersion } : {}),
      ...(parsed.data.mode ? { mode: parsed.data.mode } : {}),
    },
  });

  return NextResponse.json({
    ok: true,
    accepted: parsed.data.events.length,
    summary,
    ...(passiveAccepted && {passiveAccepted}),
    ...(business.length && {business}),
  });
}
