import { randomUUID } from "node:crypto";
import { expect, it, vi } from "vitest";
import prisma from "@/lib/prisma";
import { flushAlertMail } from "@/lib/alert-mail";
import { flushMail } from "@/lib/incident-mail";
import { syncIncidents } from "@/lib/incident-scheduler";

const sendMail=vi.hoisted(()=>vi.fn());
vi.mock("nodemailer",()=>({createTransport:()=>({sendMail,close:vi.fn()})}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps brief upstream errors local and handles a shared host once",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),now=new Date(),email="ops@example.test";
  vi.stubEnv("SMTP_HOST","smtp.example.test");
  vi.stubEnv("SMTP_FROM_EMAIL","from@example.test");
  vi.stubEnv("OCULA_ADMIN_EMAIL",email);
  const agent=await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test",
    businesses:{create:Array.from({length:6},(_,i)=>({name:uid+i,owner:"",unit:"",environment:"test",importance:"一般",rules:[]}))}}});
  const open=(metric:string,age:number)=>prisma.hostAlert.create({data:{agentId:agent.id,metric,threshold:3,value:3,
    openedAt:new Date(+now-age*60000),lastSeenAt:now}});
  const resolve=(id:string)=>prisma.hostAlert.update({where:{id},data:{resolvedAt:now}});
  const run=async()=>{await syncIncidents();await flushAlertMail();await flushMail();};
  const where={signals:{some:{resource:"agent:"+agent.id}}};
  try{
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:true,hosts:true,recipients:[email]}});
    const brief=await open("nginxBroken",5);
    await run();
    expect(await prisma.incident.count({where})).toBe(0);
    expect(await prisma.alertMailDelivery.findFirst({where:{sourceId:brief.id}})).toMatchObject({attempts:0});
    await resolve(brief.id);
    await run();
    expect(sendMail).not.toHaveBeenCalled();
    const stale=await open("nginxTimeout",20);
    await prisma.hostAlert.update({where:{id:stale.id},data:{lastSeenAt:new Date(+now-3*60000)}});
    await run();
    expect(sendMail).not.toHaveBeenCalled();
    await resolve(stale.id);
    const sustained=await open("nginxRefused",11);
    await run();
    expect(sendMail).toHaveBeenCalledTimes(1);
    expect(sendMail.mock.calls[0][0].subject).toContain("服务异常");
    await resolve(sustained.id);
    await run();
    const repeat=await open("nginxRefused",10);
    await run();
    expect(await prisma.alertMailDelivery.findFirst({where:{sourceId:repeat.id}})).toMatchObject({attempts:0});
    await prisma.hostAlert.update({where:{id:sustained.id},data:{openedAt:new Date(+now-80*60000),
      lastSeenAt:new Date(+now-62*60000),resolvedAt:new Date(+now-61*60000)}});
    await run();
    await resolve(repeat.id);
    await run();
    expect(sendMail).toHaveBeenCalledTimes(2);
    expect(await prisma.incident.count({where})).toBe(0);
    const security=await open("serviceFailures",0);
    await run();
    await run();
    expect(sendMail).toHaveBeenCalledTimes(3);
    expect(await prisma.incident.count({where})).toBe(1);
    await resolve(security.id);
    await syncIncidents(+now+20*60000);
    const item=await prisma.incident.findFirstOrThrow({where,include:{activities:true}});
    expect(item.businessId).toBe("unassigned:host:agent:"+agent.id);
    expect(item.endedAt).not.toBeNull();
    expect(item.activities.filter(a=>a.recipients.length).map(a=>a.action)).toEqual(["create"]);
  }finally{
    vi.unstubAllEnvs();
    await prisma.alertMailDelivery.deleteMany();
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:false,recipients:[]}});
    await prisma.incident.deleteMany({where});
    await prisma.agentNode.delete({where:{id:agent.id}});
    await prisma.businessSystem.deleteMany({where:{name:{startsWith:uid}}});
  }
});
