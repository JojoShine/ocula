import { EventEmitter } from "node:events";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { readSSH } from "../ssh-monitor";

const mock = vi.hoisted(()=>({client:undefined as EventEmitter|undefined}));
vi.mock("ssh2",async()=>{
  const {EventEmitter}=await import("node:events");
  return {Client:class extends EventEmitter {
    connect(){ mock.client=this; }
    destroy(){ this.emit("close"); }
    exec(){}
  }};
});
const device={host:"example.test",port:22,name:"test",username:"reader",authType:"password" as const,fingerprint:"",disk:"",iface:""};
const start=()=>readSSH(device,{device,secret:"test"}).catch(error=>error);
beforeEach(()=>vi.useFakeTimers());
afterEach(()=>{vi.useRealTimers();});
it("allows 30 seconds for authentication after the handshake and ignores rekey",async()=>{
  const result=start();
  vi.advanceTimersByTime(7000);
  mock.client!.emit("connect");
  vi.advanceTimersByTime(7000);
  mock.client!.emit("handshake");
  vi.advanceTimersByTime(29000);
  mock.client!.emit("handshake");
  vi.advanceTimersByTime(1000);
  expect(await result).toMatchObject({stage:"auth",code:"timeout",pause:false});
  expect(vi.getTimerCount()).toBe(0);
});
it.each([["network",[]],["handshake",["connect"]],["metrics",["connect","handshake","ready"]]] as const)(
  "isolates %s timeouts",async(stage,events)=>{
    const result=start();
    for(const event of events) mock.client!.emit(event);
    vi.advanceTimersByTime(13000);
    expect(await result).toMatchObject({stage,code:"timeout"});
  });
it("never forwards raw server errors and preserves the pause on explicit rejection",async()=>{
  for(const [level,code,pause] of [["client-authentication","rejected",true],["client-socket","reset",false]] as const){
    const result=start();
    mock.client!.emit("connect");mock.client!.emit("handshake");
    mock.client!.emit("error",Object.assign(new Error("private server text"),{level,code:"ECONNRESET"}));
    const error=await result;
    expect(error).toMatchObject({stage:"auth",code,pause});
    expect(error.message).not.toContain("private server text");
  }
});
