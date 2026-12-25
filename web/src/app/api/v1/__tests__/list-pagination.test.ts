import { expect, it, vi } from "vitest";
import { GET as getAttacks } from "../attack-events/route";
import { GET as getBehavior } from "../behavior/route";

const query = vi.hoisted(() => vi.fn());
vi.mock("@/lib/prisma", () => ({ default: { $queryRaw: query, agentNode:{findMany:async()=>[]} } }));
vi.mock("@/lib/api-auth", () => ({
  requireAdminSession: () => ({ ok: true, isAdmin: true }),
  requireReadSession: async () => ({ ok: true, isAdmin: true }),
}));

it("keeps the group count separate from attack event rows and marks the last page", async () => {
  query.mockResolvedValueOnce([{ total: 21, requests: 3 }]);
  const result = await getAttacks(new Request("http://localhost/api/v1/attack-events?page=3&pageSize=10"));
  expect(await result.json()).toEqual({ page: 3, total: 21, hasNextPage: false, items: [{ requests: 3 }] });
  expect(query.mock.lastCall?.slice(-2)).toEqual([10, 20]);
});

it("uses the requested behavior page size, caps it, and retains the previous API default", async () => {
  for (const [params, size] of [["", 12], ["&pageSize=20", 20], ["&pageSize=999", 50]] as const) {
    query.mockResolvedValueOnce([]);
    const result = await getBehavior(new Request("http://localhost/api/v1/behavior?page=3" + params));
    expect(result.status).toBe(200);
    expect(query.mock.lastCall?.slice(-2)).toEqual([size, 2 * size]);
  }
});
