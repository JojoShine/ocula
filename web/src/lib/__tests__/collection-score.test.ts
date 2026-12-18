import { expect, it } from "vitest";
import { collectionScore } from "../collection-score";

const healthy = { name: "node-1", state: "正常", reason: "已上报" };
const offline = { name: "node-2", state: "离线", reason: "无心跳" };
const pending = { name: "node-3", state: "数据不足", reason: "等待上报" };
const samples = { total: 100, network: 60, logs: 70, both: 30, ip: 100, status: 100 };

it("partitions requests by channel without counting dual observations twice", () => {
  const result = collectionScore(samples, [healthy]);
  expect(result.sources).toEqual({ logs: 40, network: 30, both: 30, unknown: 0 });
  expect(result.score).toBe(100);
  expect(collectionScore({ ...samples, network: 0, logs: 100, both: 0 }, [healthy]).score).toBe(100);
});

it("explains weighted points and prioritizes a failed node", () => {
  const result = collectionScore({ ...samples, logs: 60, ip: 50, status: 95 }, [healthy, offline, pending]);
  expect(result.rows.map(r => r.points)).toEqual([20, 18, 19, 10]);
  expect(result.waiting).toBe(1);
  expect(result.score).toBe(67);
  expect(result.advice).toContain("node-2");
  expect(result.grade).toBe("需优先排查");
});

it("withholds total score when no requests or no assessable nodes exist", () => {
  const empty = { total: 0, network: 0, logs: 0, both: 0, ip: 0, status: 0 };
  expect(collectionScore(empty, [healthy]).score).toBeNull();
  expect(collectionScore(empty, [offline]).advice).toContain("无心跳");
  expect(collectionScore(samples, []).score).toBeNull();
  expect(collectionScore(samples, [pending]).score).toBeNull();
  expect(collectionScore(samples, [healthy, pending]).score).toBe(100);
});

it("keeps zero distinct from unknown and explains the biggest missing field", () => {
  const result = collectionScore({ ...samples, ip: 0 }, [healthy]);
  expect(result.score).toBe(80);
  expect(result.grade).toBe("有待改善");
  expect(result.headline).toContain("100 次请求没有来源 IP");
  expect(collectionScore({total: 1, network: 0, logs: 0, both: 0, ip: 0, status: 0}, [offline]).score).toBe(0);
  expect(collectionScore({...samples,ip:50}, [healthy]).grade).toBe("良好");
});
