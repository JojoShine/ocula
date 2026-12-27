import { describe, expect, it, vi } from "vitest";
import { generateAgentToken } from "@/lib/auth";

const mocks = vi.hoisted(() => ({
  db: {
    $transaction: vi.fn(),
    agentNode: { findUnique: vi.fn(), update: vi.fn() },
    agentLogStream: { createMany: vi.fn(), updateMany: vi.fn(), findUnique: vi.fn() },
  },
  ingest: vi.fn(),
}));
vi.mock("@/lib/prisma", () => ({ default: mocks.db }));
vi.mock("@/lib/ingest", () => ({ ingestEvents: mocks.ingest }));

import { POST } from "./route";

describe("durable log batch", () => {
  it("confirms retried batches without ingesting the same events twice", async () => {
    const token = generateAgentToken();
    mocks.db.agentNode.findUnique.mockResolvedValue({ id: "agent-1", tokenHash: token.tokenHash, status: "active", mode: "logs" });
    mocks.db.$transaction.mockImplementation(async (fn) => fn(mocks.db));
    mocks.db.agentLogStream.updateMany.mockResolvedValueOnce({ count: 1 }).mockResolvedValueOnce({ count: 0 });
    mocks.db.agentLogStream.findUnique.mockImplementation(async () => ({
      sequence: 1,
      digest: mocks.db.agentLogStream.updateMany.mock.calls[0][0].data.digest,
    }));
    mocks.ingest.mockResolvedValue({ processedEvents: 1 });

    const logBatch = { streamId: "a".repeat(32), sequence: 1 };
    const send = () => POST(new Request("http://console.test/api/v1/ingest/batch", {
      method: "POST",
      headers: { authorization: `Bearer ${token.token}` },
      body: JSON.stringify({
        mode: "logs", logBatch, events: [{
          occurredAt: "2026-12-08T01:02:03Z", host: "example.test", method: "GET",
          sourceIp:"8.8.8.8",quality:{family:"absent",peerIp:"192.0.2.4",forwarded:["8.8.8.8"]},
          rawPath: "/health", normalizedPath: "/health", authType: "none", statusCode: 200, findings: [],
        }],
      }),
    }));

    for (let i = 0; i < 2; i++) {
      const res = await send();
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ accepted: 1, logBatch });
    }
    expect(mocks.ingest).toHaveBeenCalledTimes(1);
    expect(mocks.ingest.mock.calls[0][0][0].quality).toEqual({family:"absent",peerIp:"192.0.2.4"});
    expect(mocks.ingest.mock.calls[0][1]).toMatchObject({ agentId: "agent-1", db: mocks.db, metadataOnly: true });
  });
});
