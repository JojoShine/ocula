import { randomUUID } from "node:crypto";
import { expect,it } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import type { BusinessHealth } from "@/lib/business-health";
import prisma from "@/lib/prisma";
import { alertKeys } from "@/lib/host-security";
import { GET } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps host security and log alerts separate from shared business health",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const id=randomUUID(),at=new Date();
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const names=[id+"-a",id+"-b"];
  async function states(){
    const res=await GET(new Request("http://localhost/api/v1/businesses?health=1",{headers:{cookie}}));
    const {systems}:BusinessHealth=await res.json();
    return names.map(name=>systems.find(s=>s.name===name)?.state);
  }
  const alert=(metric:string)=>prisma.hostAlert.create({data:{agentId:id,metric,threshold:3,value:3,openedAt:at,lastSeenAt:at}});
  try{
    await prisma.agentNode.create({data:{id,name:id,mode:"unified",tokenHash:id,tokenPrefix:"test",lastHeartbeatAt:at,
      statsJson:{host:{},hostReceivedAt:+at,statsReceivedAt:+at,queued:0,sentEvents:1,droppedCount:0,failedBatches:0,uptimeSec:60,
        modules:{applied:{network:true,host:true,logs:false,security:true,discovery:false},networkState:"running",iface:"eth0",ports:"80",captured:1}}}});
    for(const name of names){
      await prisma.businessSystem.create({data:{name,owner:"",unit:"",importance:"一般",environment:"test",rules:[],
        agents:{connect:{id}},monitors:{create:{id:name,name,host:name+".example.test",kind:"https",port:443,ifIndex:0,path:"/",
          checks:{create:{at,ok:true,message:"",metrics:{},ms:10}}}}}});
    }
    const normal=["运行正常","运行正常"];
    expect(await states()).toEqual(normal);
    await alert("sshFailures");
    expect(await states()).toEqual(normal);
    for(const key of alertKeys)if(key!=="sshFailures")await alert(key);
    expect(await states()).toEqual(normal);
    expect(await prisma.hostAlert.count({where:{agentId:id,resolvedAt:null}})).toBe(alertKeys.length);
    const monitorAlert=await prisma.hostAlert.create({data:{monitorId:names[0],metric:"availability",threshold:3,openedAt:at,lastSeenAt:at}});
    expect(await states()).toEqual(["运行异常","运行正常"]);
    await prisma.hostAlert.update({where:{id:monitorAlert.id},data:{resolvedAt:at}});
    await prisma.sshDevice.create({data:{id,name:id,host:id+".example.test",port:22,username:"test",authType:"password",
      fingerprint:"",iface:"",disk:"",sealed:"",nextPollAt:at,sampledAt:at,lastError:"timeout",snapshot:{},counters:{},
      businesses:{connect:{name:names[0]}}}});
    expect(await states()).toEqual(["监控不完整","运行正常"]);
    await prisma.sshDevice.update({where:{id},data:{lastError:null}});
    expect(await states()).toEqual(normal);
    await prisma.serviceCheck.updateMany({where:{monitorId:names[0]},data:{ok:false}});
    expect(await states()).toEqual(["运行异常","运行正常"]);
    await alert("cpu");
    expect(await states()).toEqual(["运行异常","运行异常"]);
  }finally{
    await prisma.businessSystem.deleteMany({where:{name:{in:names}}});
    await prisma.sshDevice.deleteMany({where:{id}});
    await prisma.serviceMonitor.deleteMany({where:{id:{in:names}}});
    await prisma.agentNode.deleteMany({where:{id}});
  }
});
