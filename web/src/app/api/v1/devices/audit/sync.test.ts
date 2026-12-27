import { expect, it, vi } from "vitest";
import { GET, POST } from "./route";
import { writeAuditLog } from "@/lib/api-auth";
import { syncLiveCveCatalog } from "@/lib/cve-sync";

vi.mock("@/lib/api-auth", () => ({
  requireAdminSession: () => ({ ok: true, username: "test" }),
  requireReadSession: () => ({ ok: true }),
  parseJsonBody: async (req: Request) => ({ ok: true, data: await req.json() }),
  writeAuditLog: vi.fn(),
}));
vi.mock("@/lib/prisma", () => ({ default: { hostAdvisoryCatalog: { findUnique: async () => null } } }));
vi.mock("@/lib/cve-sync", () => ({
  syncLiveCveCatalog: vi.fn(),
  isCveSyncRunning: () => false,
  cveSyncProgress: () => ({ progress: "NVD 已完成 2/16", error: null }),
}));

it("responds before synchronization finishes and audits completion", async () => {
  let finish!: () => void;
  vi.mocked(syncLiveCveCatalog).mockImplementationOnce(async () => {
    await new Promise<void>(resolve => { finish = resolve; });
    return { ok: true, version: "test", sources: [], cveCount: 2, kevCount: 0, nvdComponents: 16, nvdRules: 2, osvRules: 0, vendorUpdated: 3, warnings: [] };
  });
  const url = "http://localhost/api/v1/devices/audit";
  const start = await POST(new Request(url, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ action: "syncOnline", background: true }) }));
  expect(start.status).toBe(202);
  const status = await GET(new Request(url + "?syncStatus=1"));
  expect(await status.json()).toMatchObject({ progress: "NVD 已完成 2/16" });
  expect(writeAuditLog).not.toHaveBeenCalled();
  finish();
  await vi.waitFor(() => expect(writeAuditLog).toHaveBeenCalledOnce());
});
