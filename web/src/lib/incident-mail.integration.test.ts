import {randomUUID} from "node:crypto";
import {it,expect,vi} from "vitest";
import {getAdminCredentials} from "./auth";
import {flushMail} from "./incident-mail";
import {flushAlertMail} from "./alert-mail";
import {flushNotifications,record} from "./incident-notifications";
import prisma from "./prisma";

const sendMail=vi.hoisted(()=>vi.fn());
vi.mock("nodemailer",()=>({createTransport:()=>({sendMail,close:vi.fn()})}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("deduplicates shared host mail and batches only authorized incident updates",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const now=new Date(),host=randomUUID()+".test",admin=getAdminCredentials().username;
  vi.stubEnv("OCULA_ADMIN_EMAIL","ops@example.test");
  vi.stubEnv("SMTP_HOST","smtp.example.test");
  vi.stubEnv("SMTP_FROM_EMAIL","from@example.test");
  const device=await prisma.sshDevice.create({data:{host,name:"测试设备",username:"test",port:22,authType:"password",
    fingerprint:"test",iface:"eth0",disk:"/",sealed:"unused",sampledAt:now,nextPollAt:now,snapshot:{},counters:{}}});
  const member=await prisma.incidentMember.create({data:{username:host,passwordHash:"unused",role:"operator",
    email:"owner@example.test",businessIds:[host+"0",host+"1"]}});
  try{
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:true,hosts:true,recipients:["ops@example.test"]}});
    const alert=await prisma.hostAlert.create({data:{sshId:device.id,metric:"serviceFailures",threshold:3,value:6,openedAt:now,lastSeenAt:now}});
    const signal={kind:"host",sourceId:alert.id,fingerprint:host,title:"test",detail:"private",severity:"medium",endpoints:[],
      observedAt:now,openedAt:now,lastSeenAt:now};
    const items=await Promise.all(Array.from({length:6},(_,i)=>prisma.incident.create({data:{businessId:host+i,
      businessName:"业务"+i,owner:host,importance:"一般",openedAt:now,lastSeenAt:now,signals:{create:signal},
      ...(i<2&&{assignee:host,assigneeMemberId:member.id})}})));
    const notify=(action:string)=>Promise.all(items.map(i=>record(prisma,i,action,"private",now)));
    await notify("create");
    await prisma.incidentMember.update({where:{id:member.id},data:{businessIds:[host+"0"]}});
    await flushAlertMail();
    await Promise.all([flushMail(),flushMail()]);
    expect(sendMail.mock.calls.map(([m])=>m.to)).toEqual(["ops@example.test","owner@example.test"]);
    expect(sendMail.mock.calls[1][0].text).toContain("业务0");
    expect(sendMail.mock.calls[1][0].text).not.toContain("业务1");
    await prisma.incidentMember.update({where:{id:member.id},data:{enabled:false}});
    await notify("escalate");
    await flushMail();
    expect(sendMail).toHaveBeenCalledTimes(3);
    expect(sendMail.mock.calls[2][0].text).toContain("业务5");
    expect(sendMail.mock.calls[2][0].text).not.toContain("private");
    await prisma.hostAlert.update({where:{id:alert.id},data:{resolvedAt:now}});
    await prisma.incidentSignal.updateMany({where:{sourceId:alert.id},data:{endedAt:now}});
    await prisma.incident.updateMany({where:{owner:host},data:{endedAt:now}});
    await notify("inactive");
    await notify("escalate");
    await flushMail();
    await flushAlertMail();
    expect(sendMail).toHaveBeenCalledTimes(4);
    expect(await prisma.incidentActivity.count({where:{incident:{owner:host}}})).toBe(24);
    await prisma.incidentSignal.create({data:{...signal,incidentId:items[0].id,kind:"risk",sourceId:randomUUID()}});
    await notify("inactive");
    sendMail.mockRejectedValueOnce(new Error("smtp"));
    await flushMail();
    expect(await prisma.incidentEmail.count({where:{recipient:admin,delivery:"retry"}})).toBe(1);
    expect(sendMail.mock.calls[4][0].subject).toContain("业务0");
    await prisma.incidentEmail.updateMany({where:{delivery:"retry"},data:{nextTry:now}});
    await flushMail();
    expect(sendMail).toHaveBeenCalledTimes(6);
    expect(await prisma.incidentEmail.count({where:{delivery:"sent",attempts:2}})).toBe(1);
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:false}});
    await notify("inactive");
    await Promise.all([flushMail(),flushMail()]);
    expect(sendMail).toHaveBeenCalledTimes(7);
    expect(sendMail.mock.calls[6][0].subject).toContain("6 条");
    const gap=await prisma.incident.create({data:{businessId:host+"gap",businessName:"采集测试",owner:host,
      importance:"一般",openedAt:now,lastSeenAt:now,signals:{create:{...signal,fingerprint:"ssh:"+device.id+":stale",sourceId:randomUUID()}}}});
    vi.stubEnv("OCULA_INCIDENT_WEBHOOK","https://webhook.example.test/");
    const webhook=vi.fn();
    vi.stubGlobal("fetch",webhook);
    for(const action of ["create","attached","escalate","inactive"])await record(prisma,gap,action,"private",now);
    await flushNotifications();
    expect(webhook).not.toHaveBeenCalled();
    expect(await prisma.incidentActivity.count({where:{incidentId:gap.id,delivery:"skipped",nextTry:null}})).toBe(4);
    await flushMail();
    expect(sendMail).toHaveBeenCalledTimes(7);
    expect(await prisma.incidentActivity.count({where:{incidentId:gap.id,recipients:{has:admin}}})).toBe(4);
    await prisma.incidentSignal.create({data:{...signal,incidentId:gap.id,kind:"risk",sourceId:randomUUID()}});
    await record(prisma,gap,"attached","private",now);
    await flushMail();
    expect(sendMail).toHaveBeenCalledTimes(8);
  }finally{
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    await prisma.incident.deleteMany({where:{owner:host}});
    await prisma.incidentMember.delete({where:{id:member.id}});
    await prisma.alertMailDelivery.deleteMany();
    await prisma.alertMailConfig.update({where:{id:1},data:{enabled:false,recipients:[]}});
    await prisma.sshDevice.delete({where:{id:device.id}});
  }
});
