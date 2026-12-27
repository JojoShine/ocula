import { beforeEach, expect, it, vi } from "vitest";
import { GET, POST } from "./route";
import { BUNDLED_CATALOG } from "@/lib/cve-catalog";

const mocks = vi.hoisted(() => ({
  upsert: vi.fn(), admin: vi.fn(), read: vi.fn(), ssh: vi.fn(), agent: vi.fn(), devices: vi.fn(), agents: vi.fn(), catalog: vi.fn(),
}));
vi.mock("@/lib/api-auth", () => ({
  requireReadSession: mocks.read,
  requireAdminSession: mocks.admin,
  parseJsonBody: async (req: Request) => ({ ok: true, data: await req.json() }),
  writeAuditLog: vi.fn(),
  jsonError: (error: string, status = 400) => Response.json({ error }, { status }),
}));
vi.mock("@/lib/prisma", () => ({ default: {
  hostAdvisoryCatalog: { upsert: mocks.upsert },
  sshDevice: { findUnique: mocks.ssh, findMany: mocks.devices },
  agentNode: { findFirst: mocks.agent, findMany: mocks.agents },
} }));
vi.mock("@/lib/cve-catalog-store", () => ({ loadActiveCatalog: mocks.catalog }));

const read = (params: Record<string, string>) =>
  GET(new Request("http://localhost/api/v1/devices/audit?" + new URLSearchParams(params)));
const group = "host:nginx:1.28.1:";
const audit = { auditedAt: "2026-12-26", components: [
  { name: "nginx", version: "1.28.1", source: "host" },
  { name: "nginx", version: "1.28.1", source: "container", detail: "proxy" },
] };
beforeEach(() => {
  vi.clearAllMocks();
  mocks.read.mockResolvedValue({ ok: true });
  mocks.catalog.mockResolvedValue({ catalog: { cves: Array.from({ length: 99 }, (_, i) => ({
    component: "nginx", cveId: "CVE-2026-" + (1000 + i), kev: i === 0,
    severity: i === 0 ? "medium" : "critical", title: "测试漏洞", summary: "明细说明",
    fixedVersion: "1.28.3", ranges: [{ maxExclusive: "1.28.3" }],
  })) } });
  const device = { id: "one", name: "test", snapshot: {}, hostTags: [], softwareAudit: audit };
  mocks.devices.mockResolvedValue([device]);
  mocks.agents.mockResolvedValue([]);
  mocks.ssh.mockResolvedValue(device);
  mocks.agent.mockResolvedValue({ statsJson: { host: { interface: "", disk: "", values: {} }, softwareAudit: audit } });
});

it("finds a low-ranked CVE without returning the detail list", async () => {
  const res = await (await read({ q: "CVE-2026-1001" })).json();
  expect(res.rows).toHaveLength(1);
  const { summary } = res.rows[0];
  expect(summary).not.toHaveProperty("advisories");
  expect(summary.total).toBe(198);
  expect(summary.groups).toHaveLength(2);
  expect(summary.groups.find((g: { id: string }) => g.id === group)).toMatchObject({ cves: 99, severity: "critical", kev: true });
  expect(JSON.stringify(summary)).not.toContain("明细说明");
});

it("pages one SSH component in stable order, including the last 9 matches", async () => {
  const ids = [];
  for (let page = 1; page <= 10; page++) {
    const res = await (await read({ hostId: "ssh-one", group, page: String(page), pageSize: "200" })).json();
    expect(res.pagination).toMatchObject({ total: 99, pageSize: 10, page, totalPages: 10 });
    expect(res.rows).toHaveLength(page === 10 ? 9 : 10);
    for (const row of res.rows) {
      expect(row.componentId).toBe(group);
      ids.push(row.cveIds[0]);
    }
  }
  expect(ids[0]).toBe("CVE-2026-1000");
  expect(new Set(ids).size).toBe(99);
  expect(mocks.devices).not.toHaveBeenCalled();
  expect(mocks.agents).not.toHaveBeenCalled();
});

it("scopes Agent details and rejects invalid, missing or unauthorized requests", async () => {
  const req = { hostId: "agent-two", group };
  const res = await (await read({ ...req, page: "11" })).json();
  expect(res.pagination.page).toBe(10);
  expect(mocks.agent).toHaveBeenCalledWith(expect.objectContaining({ where: expect.objectContaining({ id: "two", status: "active" }) }));
  expect(mocks.ssh).not.toHaveBeenCalled();
  expect((await read({ group })).status).toBe(400);
  expect((await read({ ...req, group: "gone" })).status).toBe(404);
  mocks.agent.mockResolvedValueOnce(null);
  expect((await read(req)).status).toBe(404);
  mocks.read.mockResolvedValueOnce({ ok: false, response: new Response(null, { status: 401 }) });
  expect((await read(req)).status).toBe(401);
});

it("exports the catalog without inventory only for administrators", async () => {
  mocks.admin.mockReturnValueOnce({ ok: false, response: new Response(null, { status: 403 }) });
  expect((await read({ export: "catalog" })).status).toBe(403);
  mocks.admin.mockReturnValueOnce({ ok: true });
  const catalog = { version: "offline", vendor: { curl: { checkedAt: "2026-12-27T00:00:00Z" } } };
  mocks.catalog.mockResolvedValueOnce({ catalog });
  const res = await read({ export: "catalog" });
  expect(res.headers.get("content-disposition")).toContain("attachment");
  expect(await res.json()).toEqual(catalog);
  expect(mocks.devices).not.toHaveBeenCalled();
  expect(mocks.agents).not.toHaveBeenCalled();
});

it("imports an exported vendor feed into a fresh environment and preserves it on a CVE-only import", async () => {
  mocks.admin.mockReturnValue({ ok: true, username: "admin" });
  const vendor = { curl: { checkedAt: "2026-12-27T01:00:00.000Z", ranges: { "CVE-2020-8177": [["7.20.0", "7.71.0"]] } } };
  const catalog = { ...BUNDLED_CATALOG, vendor };
  mocks.catalog.mockResolvedValueOnce({ catalog }).mockResolvedValueOnce({ catalog: BUNDLED_CATALOG }).mockResolvedValueOnce({ catalog });
  const downloaded = await (await read({ export: "catalog" })).json();
  for (const payload of [downloaded, BUNDLED_CATALOG]) {
    const res = await POST(new Request("http://localhost/api/v1/devices/audit", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: "importCatalog", catalog: payload }),
    }));
    expect(res.status).toBe(200);
    expect(mocks.upsert.mock.lastCall?.[0].update.payload.vendor).toEqual(vendor);
  }
});
