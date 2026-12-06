import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { parseHarToIngestEvents } from "@/lib/detector";
import { ingestEvents } from "@/lib/ingest";
import { jsonError, requireAdminSession, writeAuditLog } from "@/lib/api-auth";

const MAX_HAR_BYTES = 20 * 1024 * 1024; // 20 MB

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const contentType = (req.headers.get("content-type") ?? "").toLowerCase();
  let harInput: unknown;
  let sourceName = "har_upload";

  try {
    if (contentType.includes("multipart/form-data")) {
      const formData = await req.formData();
      const fileField = formData.get("file") ?? formData.get("har");
      if (!fileField) {
        return jsonError("Missing HAR file or har field in form data", 400);
      }
      if (typeof fileField === "string") {
        if (Buffer.byteLength(fileField, "utf8") > MAX_HAR_BYTES) {
          return jsonError("HAR payload exceeds 20MB limit", 413);
        }
        harInput = fileField;
      } else {
        if (fileField.size > MAX_HAR_BYTES) {
          return jsonError("HAR file exceeds 20MB limit", 413);
        }
        sourceName = fileField.name || sourceName;
        harInput = await fileField.text();
      }
    } else {
      const text = await req.text();
      if (!text.trim()) {
        return jsonError("Empty HAR request body", 400);
      }
      if (Buffer.byteLength(text, "utf8") > MAX_HAR_BYTES) {
        return jsonError("HAR payload exceeds 20MB limit", 413);
      }

      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(text);
      } catch {
        return jsonError("Invalid JSON in HAR payload", 400);
      }

      if (
        parsedJson &&
        typeof parsedJson === "object" &&
        "har" in parsedJson &&
        (parsedJson as Record<string, unknown>).har !== undefined
      ) {
        const wrapper = parsedJson as { har: unknown; filename?: unknown };
        harInput = wrapper.har;
        if (typeof wrapper.filename === "string" && wrapper.filename.trim()) {
          sourceName = wrapper.filename.trim().slice(0, 128);
        }
      } else {
        harInput = parsedJson;
      }
    }
  } catch {
    return jsonError("Failed to read HAR upload payload", 400);
  }

  let events;
  try {
    events = parseHarToIngestEvents(harInput);
  } catch (err) {
    return jsonError(
      err instanceof Error ? err.message : "Invalid HAR 1.2 document",
      400
    );
  }

  const summary = await ingestEvents(events, { agentId: null });

  await writeAuditLog({
    actor: auth.username,
    action: "ingest.har",
    targetType: "har_import",
    targetId: sourceName,
    detailJson: {
      parsedEvents: events.length,
      summary: summary as unknown as Prisma.InputJsonValue,
    },
  });

  return NextResponse.json({
    ok: true,
    parsedEvents: events.length,
    summary,
  });
}
