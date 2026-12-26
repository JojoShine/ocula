import { expect,it,vi } from "vitest";
import { startDeviceMonitor } from "../device-scheduler";
import { collect,MonitorError } from "../ssh-monitor";

const db=vi.hoisted(()=>({
  sshDevice:{findMany:vi.fn(),updateMany:vi.fn().mockResolvedValue({count:1})},
  auditLog:{create:vi.fn()},
  $transaction:vi.fn((run)=>run(db)),
}));
vi.mock("../prisma",()=>({default:db}));
vi.mock("../ssh-monitor",async importOriginal=>({...await importOriginal<typeof import("../ssh-monitor")>(),collect:vi.fn()}));
vi.mock("../host-history",()=>({recordHost:vi.fn()}));

it("polls 54 due hosts within a minute while keeping at most five SSH samples active",async()=>{
  vi.useFakeTimers();
  vi.stubEnv("OCULA_DEVICE_KEY_FILE","fixture");
  const queue=Array.from({length:54},(_,i)=>({id:String(i),host:"host"+i,name:"test",username:"test",port:22,
    authType:"password",fingerprint:"SHA256:"+"A".repeat(43),iface:"",disk:"",snapshot:{},sealed:"private",nextPollAt:new Date(),lastError:null}));
  db.sshDevice.findMany.mockImplementation(({take})=>take===80?[]:queue.splice(0,take));
  let active=0,peak=0;
  vi.mocked(collect).mockImplementation(async device=>{
    peak=Math.max(peak,++active);
    await new Promise(resolve=>setTimeout(resolve,Number(device.host.slice(4))<7?10100:500));
    active--;
    if(device.host==="host0")throw new MonitorError("auth","timeout");
    return {snapshot:{interface:"",disk:"",values:{}},counters:{},sampledAt:new Date(),lastError:null};
  });
  try{
    startDeviceMonitor();
    await vi.advanceTimersByTimeAsync(59999);
    expect(collect).toHaveBeenCalledTimes(54);
    expect(peak).toBeLessThanOrEqual(5);
    expect(db.auditLog.create).toHaveBeenCalledTimes(1);
    expect(db.auditLog.create.mock.calls[0][0].data).toMatchObject({targetId:"0",detailJson:{stage:"auth",code:"timeout",durationMs:10100}});
    expect(JSON.stringify(db.auditLog.create.mock.calls)).not.toContain("private");
  }finally{
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllEnvs();
    Reflect.deleteProperty(globalThis,"oculaDeviceTimer");
  }
});
