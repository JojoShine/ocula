import { afterEach, expect, it, vi } from "vitest";
import { sync } from "../intel-sync";

const db = vi.hoisted(() => ({
  intelSource: {
    upsert: vi.fn(async () => ({ enabled: true, version: "previous" })),
    findUnique: vi.fn(),
    updateMany: vi.fn(async (_args: unknown) => ({ count: 1 })),
  },
  $transaction: vi.fn(),
}));
vi.mock("../prisma", () => ({ default: db }));
vi.mock("../ssh-monitor", () => ({ unsealBoundCredential: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.clearAllMocks();
});

it("renews a progressing URLhaus download and releases its current lease after a stall", async () => {
  vi.useFakeTimers();
  vi.stubEnv("OCULA_ABUSECH_KEY", "test-key-not-secret");
  let feed!: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({ start(c) { feed = c; } });
  vi.stubGlobal("fetch", async () => new Response(body));
  const job = sync("urlhaus", "test");
  for (let i = 0; i < 4; i++) {
    await vi.advanceTimersByTimeAsync(90000);
    feed.enqueue(new TextEncoder().encode("# data\n"));
  }
  await vi.advanceTimersByTimeAsync(120001);
  expect(await job).toContain("下载超时");
  const calls = db.intelSource.updateMany.mock.calls.map(([arg]) => arg);
  expect(calls.length).toBeGreaterThanOrEqual(3);
  const renewal = calls.at(-2) as { data: { lease: Date } };
  expect(calls.at(-1)).toMatchObject({ where: { lease: renewal.data.lease }, data: { lease: null } });
  expect(db.$transaction).not.toHaveBeenCalled();
});

it("retains the current feed when its mirror rejects a pull without contacting abuse.ch",async()=>{
  db.intelSource.findUnique.mockResolvedValueOnce({enabled:true,version:"https://console.example/ocula",sealed:"test"});
  const {unsealBoundCredential}=await import("../ssh-monitor");
  vi.mocked(unsealBoundCredential).mockReturnValue("test");
  const fetcher=vi.fn(async()=>new Response(null,{status:503}));
  vi.stubGlobal("fetch",fetcher);
  expect(await sync("threatfox","test")).toContain("镜像源未就绪");
  expect(fetcher).toHaveBeenCalledOnce();
  expect(fetcher).toHaveBeenCalledWith("https://console.example/ocula/api/v1/engines/intel/relay?feed=threatfox",expect.anything());
  expect(db.$transaction).not.toHaveBeenCalled();
  expect(db.intelSource.updateMany.mock.calls.at(-1)?.[0]).toMatchObject({data:{lease:null,failures:{increment:1}}});
});
