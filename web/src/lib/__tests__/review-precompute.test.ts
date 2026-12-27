import {afterEach,expect,it,vi} from "vitest";
import {scheduleVersionReview,startVersionReview,readVersionReview} from "../review-precompute";
import type {Review} from "../review";

afterEach(()=>{
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.restoreAllMocks();
  Reflect.deleteProperty(globalThis,"oculaVersionReview");
});

it("warms once at startup and coalesces changes even while computing",async()=>{
  vi.useFakeTimers();
  let finish!:()=>void;
  const running=new Promise<void>(resolve=>{finish=resolve});
  const build=vi.fn(async()=>{await running;return [] as Review[]});
  startVersionReview(build);
  startVersionReview(build);
  await vi.advanceTimersByTimeAsync(1200);
  expect(build).toHaveBeenCalledTimes(1);
  scheduleVersionReview();
  scheduleVersionReview();
  await vi.advanceTimersByTimeAsync(2000);
  expect(build).toHaveBeenCalledTimes(1);
  finish();
  await vi.advanceTimersByTimeAsync(1200);
  expect(build).toHaveBeenCalledTimes(2);
  const fallback=vi.fn(async()=>[]);
  await readVersionReview(fallback);
  expect(build).toHaveBeenCalledTimes(3);
  expect(fallback).not.toHaveBeenCalled();
});

it("reads fresh inventory after a failed warmup and works without instrumentation",async()=>{
  vi.useFakeTimers();
  const build=vi.fn(async()=>[] as Review[]);
  await readVersionReview(build);
  expect(build).toHaveBeenCalledTimes(1);
  vi.spyOn(console,"warn").mockImplementation(()=>{});
  startVersionReview(build.mockRejectedValueOnce(new Error("offline")));
  await vi.advanceTimersByTimeAsync(1200);
  expect(console.warn).toHaveBeenCalledTimes(1);
  expect(await readVersionReview(build)).toEqual([]);
  expect(build).toHaveBeenCalledTimes(3);
});
