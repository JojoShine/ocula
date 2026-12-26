import {randomBytes} from "node:crypto";
import {it,expect} from "vitest";
import {POST as ingest} from "../external-alerts/route";
import {digest} from "@/lib/external-alerts";
import prisma from "@/lib/prisma";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("isolates installation credentials from other hosts and shared push keys",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const token="ocula_feed_"+randomBytes(32).toString("hex");
  const row=await prisma.engineInstallation.create({data:{host:"probe.example.test",port:22,fingerprint:"fixture",
    engine:"live",provider:"suricata",tokenHash:digest(token),snapshot:{}}});
  const verify=(provider:string)=>ingest(new Request("https://example.test/api/v1/external-alerts?check=1&provider="+provider,
    {method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:"[]"}));
  try{
    expect((await verify("suricata")).status).toBe(200);
    expect((await verify("sigma")).status).toBe(401);
    expect((await prisma.engineInstallation.findUniqueOrThrow({where:{id:row.id}})).lastPushAt).toBeNull();
  }finally{await prisma.engineInstallation.delete({where:{id:row.id}});}
  expect((await verify("suricata")).status).toBe(401);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("stores only counters from the live relay without creating alerts or changing lastPushAt",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const token="ocula_feed_"+randomBytes(32).toString("hex");
  const row=await prisma.engineInstallation.create({data:{host:"relay.example.test",port:22,fingerprint:"fixture",
    engine:"live",provider:"suricata",tokenHash:digest(token),snapshot:{rules:53236}}});
  const metrics={started:1760000000,packets:120,http:8,hits:6,client:1,protocol:1,address:0,port:0,domain:1,path:1,invalid:0,
    added:1,duplicates:1,kernelDrops:0,queued:0,malformed:0,lost:0,failures:0};
  const send=(data:object)=>ingest(new Request("https://example.test/api/v1/external-alerts?provider=suricata&metrics=1",
    {method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:JSON.stringify(data)}));
  try{
    const before=await prisma.externalAlert.count();
    expect((await send({...metrics,path:8})).status).toBe(400);
    expect((await send({...metrics,url:"/private"})).status).toBe(400);
    expect((await send(metrics)).status).toBe(200);
    expect(await prisma.engineInstallation.findUniqueOrThrow({where:{id:row.id}})).toMatchObject({
      lastPushAt:null,snapshot:{rules:53236,metrics:{...metrics,receivedAt:expect.any(String)}}});
    expect(await prisma.externalAlert.count()).toBe(before);
    await prisma.engineInstallation.update({where:{id:row.id},data:{engine:"suricata"}});
    expect((await send(metrics)).status).toBe(403);
  }finally{await prisma.engineInstallation.delete({where:{id:row.id}});}
});
