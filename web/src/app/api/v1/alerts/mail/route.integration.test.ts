import { randomUUID } from "node:crypto";
import { it,expect,vi } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { flushAlertMail } from "@/lib/alert-mail";
import { GET,POST } from "./route";

const sendMail=vi.hoisted(()=>vi.fn());
vi.mock("nodemailer",()=>({createTransport:()=>({sendMail,close:vi.fn()})}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("only mails new host transitions and actionable risks, grouped per recipient",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const headers={cookie,"content-type":"application/json"};
  const get=()=>GET(new Request("http://localhost/",{headers}));
  const settings={enabled:true,hosts:true,risks:true,recipients:["ops@example.test","ops@example.test"]};
  const save=(patch:object={})=>POST(new Request("http://localhost/",{method:"POST",headers,body:JSON.stringify({...settings,...patch})}));
  const host=randomUUID()+".test",now=new Date();
  vi.stubEnv("SMTP_HOST","smtp.example.test");
  vi.stubEnv("SMTP_FROM_EMAIL","from@example.test");
  const device=await prisma.sshDevice.create({data:{host,name:"测试设备",username:"test",port:22,authType:"password",
    fingerprint:"test",iface:"eth0",disk:"/",sealed:"never-send",sampledAt:now,nextPollAt:now,snapshot:{},counters:{}}});
  const open=(metric:string,openedAt=now)=>prisma.hostAlert.create({data:{sshId:device.id,metric,threshold:90,value:94,openedAt,lastSeenAt:now}});
  const asset=await prisma.asset.create({data:{host}});
  const endpoint=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/test"}});
  const rule=await prisma.riskRule.create({data:{code:host,name:"测试风险",description:"",category:"test",severity:"high",remediation:""}});
  try {
    expect((await GET(new Request("http://localhost/"))).ok).toBe(false);
    expect(await (await get()).json()).toMatchObject({enabled:false,recipients:[]});
    await open("memory");
    expect((await save({recipients:[]})).status).toBe(400);
    expect((await save({recipients:["bad"]})).status).toBe(400);
    expect((await save({hosts:false,risks:false})).status).toBe(400);
    expect((await save()).ok).toBe(true);
    await flushAlertMail();
    expect(sendMail).not.toHaveBeenCalled();
    const cpu=await open("cpu");
    await open("disk");
    await Promise.all([flushAlertMail(),flushAlertMail()]);
    expect(sendMail).toHaveBeenCalledTimes(1);
    const message=sendMail.mock.calls[0][0];
    expect(message.to).toBe("ops@example.test");
    expect(message.text).toContain("CPU");
    expect(message.text).toContain("根分区");
    expect(message.text).not.toContain("never-send");
    await prisma.hostAlert.update({where:{id:cpu.id},data:{resolvedAt:new Date()}});
    await flushAlertMail();
    expect(sendMail.mock.calls[1][0].text).toContain("恢复");
    const fact=await prisma.riskFact.create({data:{assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,title:"never-send",severity:"high",
      evidences:{create:{occurredAt:now,httpStatus:200,authType:"none",maskedResponseSnippet:"never-send"}}}});
    await flushAlertMail();
    expect(sendMail.mock.calls[2][0].text).toContain("测试风险");
    expect(sendMail.mock.calls[2][0].text).not.toContain("never-send");
    const update=(data:object)=>prisma.riskFact.update({where:{id:fact.id},data});
    await update({status:"open",occurrenceCount:2});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    await update({status:"fixed"});
    await update({status:"reopened",reopenCount:1});
    await update({status:"false_positive"});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    const brief=await open("stale",new Date(Date.now()-290_000));
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    expect(await prisma.alertMailDelivery.findFirstOrThrow({where:{sourceId:brief.id}}))
      .toMatchObject({delivery:"skipped",nextTry:null});
    await prisma.hostAlert.update({where:{id:brief.id},data:{resolvedAt:new Date()}});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    expect(await prisma.alertMailDelivery.count({where:{sourceId:brief.id,delivery:"skipped",nextTry:null}})).toBe(2);

    const earlier=new Date(Date.now()-900_000);
    const gap=await open("stale",earlier);
    await prisma.alertMailDelivery.updateMany({where:{sourceId:gap.id},data:{delivery:"retry",attempts:1}});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    expect(await prisma.alertMailDelivery.findFirstOrThrow({where:{sourceId:gap.id}})).toMatchObject({delivery:"skipped",nextTry:null});
    // A gap mailed before the policy change must also recover silently.
    await prisma.alertMailDelivery.updateMany({where:{sourceId:gap.id},data:{delivery:"sent"}});
    await prisma.hostAlert.update({where:{id:gap.id},data:{resolvedAt:new Date()}});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    await open("cpu",earlier);
    sendMail.mockRejectedValueOnce(new Error("never-send"));
    await flushAlertMail();
    expect(await prisma.alertMailDelivery.count({where:{delivery:"retry"}})).toBe(1);
    expect((await save({enabled:false})).ok).toBe(true);
    await open("stale");
    expect(await prisma.alertMailDelivery.count({where:{nextTry:{not:null}}})).toBe(0);
    expect(sendMail).toHaveBeenCalledTimes(4);
    const devices=Array.from({length:60},(_,i)=>({...device,snapshot:{},counters:{},softwareAudit:{},id:randomUUID(),host:i+"."+host}));
    await prisma.sshDevice.createMany({data:devices});
    expect((await save({recipients:["ops@example.test","admin@example.test"]})).ok).toBe(true);
    await prisma.hostAlert.createMany({data:devices.map(d=>({sshId:d.id,metric:"stale",threshold:120,openedAt:earlier,lastSeenAt:now}))});
    await prisma.hostAlert.createMany({data:devices.map(d=>({sshId:d.id,metric:"memory",threshold:90,value:95,openedAt:earlier,lastSeenAt:now}))});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(6);
    expect(sendMail.mock.calls.slice(4).map(([m])=>m.to).sort()).toEqual(["admin@example.test","ops@example.test"]);
    expect(sendMail.mock.calls[4][0].text).not.toContain("采集中断");
    expect(sendMail.mock.calls[4][0].text.match(/内存/g)).toHaveLength(60);
    await prisma.hostAlert.updateMany({where:{sshId:devices[0].id},data:{resolvedAt:new Date()}});
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(8);
    expect(sendMail.mock.calls[6][0].text).toContain("主机恢复");
  } finally {
    vi.unstubAllEnvs();
    await prisma.alertMailDelivery.deleteMany();
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:false,recipients:[],hosts:true,risks:true}});
    await prisma.sshDevice.deleteMany({where:{host:{endsWith:host}}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.riskRule.delete({where:{id:rule.id}});
  }
});
