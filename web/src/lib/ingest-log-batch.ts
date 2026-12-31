import type { CaptureScope } from "./unified-overlap";
import { createHash } from "node:crypto";
import prisma from "@/lib/prisma";
import { parseAssetAuthority } from "@/lib/asset-host";
import { ingestEvents } from "@/lib/ingest";
import type { IngestBatchRequest, IngestEvent } from "@/lib/protocol";

export async function ingestLogBatch(
  agentId: string,
  logBatch: NonNullable<IngestBatchRequest["logBatch"]>,
  events: IngestEvent[],
  unified = false,
  captureScope?: CaptureScope,
) {
  if (events.length > 100 || events.some((event) => !parseAssetAuthority(event.host) ||
    !event.normalizedPath.startsWith("/") || event.normalizedPath !== event.rawPath || /[?#\x00-\x1f\x7f]/u.test(event.normalizedPath))) {
    return { status: "invalid" } as const;
  }
  const metadata = events.map((event): IngestEvent => ({
    ...(unified&&event.requestPath&&{requestPath:event.requestPath}),
    occurredAt: event.occurredAt,
    host: event.host === "unknown.invalid" ? `${agentId}.unattributed.invalid` : event.host,
    method: event.method, rawPath: event.normalizedPath, normalizedPath: event.normalizedPath,
    statusCode: event.statusCode, responseBytes: event.responseBytes,
    ...(event.quality && {quality:{family:event.quality.family,client:event.quality.client,peerIp:event.quality.peerIp}}),
    authType: "none", sourceIp: "", actorHash: "", findings: [], securitySignals: [],
    maskedRequest: { queryKeys: [], headerKeys: [], maskedQuery: "", contentType: "" },
    maskedResponseSnippet: "", requestKeys: [], responseKeys: [],
  }));
  const { streamId, sequence } = logBatch;
  const digest = createHash("sha256").update(JSON.stringify(metadata)).digest("hex");
  const key = { agentId, streamId };

  return prisma.$transaction(async (tx) => {
    if (sequence === 1) {
      await tx.agentLogStream.createMany({ data: [key], skipDuplicates: true });
    }
    const claimed = await tx.agentLogStream.updateMany({
      where: { ...key, sequence: sequence - 1 },
      data: { sequence, digest },
    });
    if (claimed.count === 0) {
      const previous = await tx.agentLogStream.findUnique({ where: { agentId_streamId: key } });
      return previous?.sequence === sequence && previous.digest === digest
        ? { status: "duplicate" } as const
        : { status: "out_of_order" } as const;
    }

    const summary = await ingestEvents(metadata, { agentId, db: tx, metadataOnly: true,
      ...(unified ? { unifiedSource: "log:"+streamId, captureScope } : {}) });
    return { status: "saved", summary } as const;
  }, { isolationLevel: unified ? "ReadCommitted" : "Serializable", timeout: 15_000 });
}
