import { gunzipSync } from "node:zlib";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { IngestBatchRequestSchema } from "@/lib/protocol";
import { ingestEvents } from "@/lib/ingest";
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

  const parsed = IngestBatchRequestSchema.safeParse(rawPayload);
  if (!parsed.success) {
    return jsonError(
      "Invalid ingest batch payload",
      400,
      parsed.error.flatten()
    );
  }

  const summary = await ingestEvents(parsed.data.events, {
    agentId: auth.agent.id,
    ...(auth.agent.mode === "sniff" && (!parsed.data.mode || parsed.data.mode === "sniff")
      ? { sniffTraffic: true }
      : {}),
  });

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
  });
}
