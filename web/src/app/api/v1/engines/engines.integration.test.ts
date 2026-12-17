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
