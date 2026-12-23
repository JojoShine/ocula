import { it,expect } from "vitest";
import { randomUUID } from "node:crypto";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET, POST } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("registers offline only, coalesces SSH/Agent and never overwrites credentials",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const key=randomUUID(),host="192.0.2.100",other="192.0.2.101";
  const req=(body?:unknown)=>new Request("http://localhost/api/v1/devices/inventory",{
    headers:{cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"},
    ...(body?{method:"POST",body:JSON.stringify(body)}:{})});
  expect((await GET(new Request("http://localhost"))).status).toBe(401);
  expect((await POST(new Request("http://localhost"))).status).toBe(401);
  try{
    await prisma.sshDevice.create({data:{id:key,host,name:key,port:2222,username:"reader",authType:"privateKey",
      fingerprint:"fixed",iface:"",disk:"",sealed:"fixture",nextPollAt:new Date(),sampledAt:new Date(),snapshot:{},counters:{}}});
    await prisma.agentNode.create({data:{id:key,name:host+" · 统一 Agent",tokenPrefix:"test",tokenHash:key,
      lastHeartbeatAt:new Date(),statsJson:{host:{values:{}},hostReceivedAt:Date.now()}}});
    const batch={action:"register",entries:[host,other,other].map(host=>({name:key,host,port:22}))};
    const calls=await Promise.all([POST(req(batch)),POST(req(batch))]);
    const results=await Promise.all(calls.map(r=>r.json()));
    expect(results.map(r=>r.added).sort()).toEqual([0,1]);
    const {items}=await (await GET(req())).json();
    expect(JSON.stringify(items)).not.toContain("fixture");
    expect(items).toContainEqual(expect.objectContaining({host,name:key,sources:expect.arrayContaining([
      expect.objectContaining({id:"ssh-"+key}),expect.objectContaining({id:"agent-"+key})])}));
    expect(await prisma.sshDevice.count({where:{host:other}})).toBe(0);
    const p=await prisma.pendingHost.findUniqueOrThrow({where:{host:other}});
    expect((await POST(req({action:"remove",id:p.id}))).status).toBe(200);
    expect(await prisma.sshDevice.findUnique({where:{id:key}})).toMatchObject({sealed:"fixture",port:2222});
  }finally{
    await prisma.pendingHost.deleteMany({where:{name:key}});
    await prisma.agentNode.deleteMany({where:{id:key}});
    await prisma.sshDevice.deleteMany({where:{id:key}});
  }
});
