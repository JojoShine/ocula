import { randomUUID } from "node:crypto";
import { it, expect, vi } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { collect, MonitorError } from "@/lib/ssh-monitor";
import { inventoryWithDiagnostics } from "@/lib/inventory-store";
import prisma from "@/lib/prisma";
import { POST } from "./route";

vi.mock("@/lib/ssh-monitor",async original=>({
  ...await original<typeof import("@/lib/ssh-monitor")>(),
  devicePublicKey:()=> "fixture", collect:vi.fn(), readSSH:vi.fn(),
}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("shows sanitized onboarding failures until successful save, separately from polling",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const name=randomUUID(),host="192.0.2.193",port=2201;
  const pending=await prisma.pendingHost.create({data:{name,host,port:22}});
  const device={name,host,port,username:"test-reader",authType:"password",fingerprint:"SHA256:"+"A".repeat(43),iface:"",disk:""};
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const post=(body:unknown)=>POST(new Request("http://localhost/api/v1/devices",{method:"POST",headers,body:JSON.stringify(body)}));
  const save=(id?:string)=>post({action:"save",device,id,sealed:"sealed-fixture"});
  const current=async()=> (await inventoryWithDiagnostics()).find(i=>i.host===host);
  const success=()=>vi.mocked(collect).mockResolvedValueOnce({sampledAt:new Date(),snapshot:{interface:"",disk:"",values:{}},counters:{},lastError:null});
  try{
    expect((await post({action:"tags",id:"pending-"+pending.id,tags:["业务一"]})).status).toBe(200);
    expect((await current())?.pending?.hostTags).toEqual(["业务一"]);
    vi.mocked(collect).mockRejectedValueOnce(new MonitorError("auth","timeout"));
    const response=await save();
    expect(response.status).toBe(422);
    const {details}=await response.json();
    expect(details).toMatchObject({stage:"auth",code:"timeout",durationMs:expect.any(Number)});
    const log=await prisma.auditLog.findFirstOrThrow({where:{targetId:pending.id,action:"device.save"}});
    expect(log.detailJson).toEqual({...details,host,port,status:"failed"});
    await post({action:"fingerprint",host,port});
    expect((await current())?.lastFailure).toMatchObject({...details,port});
    success();
    const {id}=await (await save()).json();
    expect(id).toBeTruthy();
    expect((await current())?.sources[0].hostTags).toEqual(["业务一"]);
    expect((await current())?.lastFailure).toBeUndefined();
    vi.mocked(collect).mockRejectedValueOnce(new MonitorError("network","refused"));
    await save(id);
    expect((await current())?.lastFailure?.code).toBe("refused");
    expect((await current())?.sources[0].status).toBe("监控正常");
    success();
    expect((await save(id)).status).toBe(200);
    expect((await current())?.sources[0].hostTags).toEqual(["业务一"]);
    expect((await current())?.lastFailure).toBeUndefined();
  }finally{
    await prisma.pendingHost.deleteMany({where:{id:pending.id}});
    await prisma.sshDevice.deleteMany({where:{name}});
    await prisma.auditLog.deleteMany({where:{targetId:pending.id}});
    await prisma.auditLog.deleteMany({where:{targetType:"sshDevice",detailJson:{path:["host"],equals:host}}});
  }
});
