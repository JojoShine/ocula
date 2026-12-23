import {randomUUID} from "node:crypto";
import {it,expect} from "vitest";
import {syncIncidents} from "@/lib/incident-scheduler";
import {parseAlerts} from "@/lib/external-alerts";
import {dismissExternal,pendingGroups,linkExternal} from "@/lib/external-triage";
import prisma from "@/lib/prisma";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("routes gateway batches to availability, pairs logs once and preserves static retries",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",ip="192.0.2.169",method="GET";
  const start=Math.floor(Date.now()/300000)*300000-600000;
  const rule_id="ffbcb82a-8319-44eb-a1fd-5111a5ac05f2";
  const agent=await prisma.agentNode.create({data:{id:uid,name:uid,tokenPrefix:"test",tokenHash:randomUUID(),mode:"unified",
    logCollection:[{host:ip,path:"/access.log"},{host:host+":81",path:"/host.log"}],
    statsJson:{modules:{ports:"81",iface:"eth0",networkState:"running",captured:0,
      applied:{host:false,network:true,logs:true,discovery:false}}}}});
  const wire=await prisma.asset.create({data:{host}}),log=await prisma.asset.create({data:{host:ip}});
  const add=async(masked:boolean,path:string,count:number,offset:number)=>{
    const asset=masked?log:wire,port=masked?0:81;
    const endpoint=await prisma.apiEndpoint.create({data:{method,assetId:asset.id,normalizedPath:path,
      observedPort:port,resourceKind:masked?"api":"static"}});
    const hits=Array.from({length:count},(_,i)=>({id:randomUUID(),endpointId:endpoint.id,agentId:uid,
      fingerprint:randomUUID(),observedBy:[masked?"log:access":"network"],bytes:173,
      occurredAt:new Date(start+1000*(1+i+offset)+(masked?0:100)),httpStatus:502,
      hashes:[],resumed:false,anonymous:false,incomplete:false,sensitive:0,alerts:[]}));
    await prisma.apiVisit.createMany({data:hits});
    const [row]=parseAlerts("sigma",JSON.stringify({rule_id,method,host:asset.host,port,path,batchHits:count,
      timestamp:hits[0].occurredAt.toISOString(),event_id:hits[0].id,status:502})).rows;
    return {endpoint,alert:await prisma.externalAlert.create({data:row})};
  };
  const ids:string[]=[];
  try{
    const a=await add(false,"/icons/aaa012345678901234567.png",26,0);
    const b=await add(false,"/icons/bbb012345678901234567.png",20,26);
    const c=await add(true,"/icons/{redacted}",70,0);
    const d=await add(true,"/other/{redacted}",11,0);
    await add(false,"/other/ccc012345678901234567.png",11,0);
    const before=(await pendingGroups(prisma)).find(g=>g.host===host&&g.path===a.alert.path)!;
    expect(before.endpointId).toBe(a.endpoint.id);
    expect(before.reason).toContain("静态资源");
    await syncIncidents();
    const keys=(await pendingGroups(prisma)).filter(g=>g.host===host||g.host===ip).map(g=>g.key);
    const signals=await prisma.incidentSignal.findMany({where:{sourceId:{in:keys}}});
    ids.push(...signals.map(s=>s.incidentId));
    const signal=signals.find(s=>s.sourceId===before.key)!;
    expect(signal.kind).toBe("gateway");
    expect(signal.endpoints[0]).toContain(a.endpoint.normalizedPath);
    expect(signal.detail).toContain("网络采集 26");
    expect(signal.detail).toContain("同组日志 70");
    const read=(id:string)=>prisma.externalAlert.findUniqueOrThrow({where:{id}});
    expect((await read(c.alert.id)).matchContext).toContain("去重后新增 24");
    expect((await read(d.alert.id)).status).toBe("archived");
    expect(await prisma.riskFact.count({where:{assetId:{in:[wire.id,log.id]}}})).toBe(0);
    await expect(linkExternal(prisma,a.alert,a.endpoint.id,"test")).rejects.toThrow("可用性");
    await prisma.incidentSignal.update({where:{id:signal.id},data:{kind:"external",title:"legacy",endpoints:[]}});
    await prisma.externalAlert.update({where:{id:a.alert.id},data:{
      matchContext:"5 分钟内网络采集 26 次 · 同组日志 70 次，其中 43 次与网络配对"}});
    await syncIncidents();
    expect((await read(a.alert.id)).matchContext).toContain("46 次与网络配对");
    expect(await prisma.incidentSignal.findUniqueOrThrow({where:{id:signal.id}})).toMatchObject({
      kind:"gateway",incidentId:signal.incidentId,endpoints:signal.endpoints});
    expect(await prisma.incidentSignal.count({where:{sourceId:before.key}})).toBe(1);
    await prisma.$transaction(tx=>dismissExternal(tx,a.alert.id,"test"));
    expect((await prisma.incidentSignal.findUniqueOrThrow({where:{id:signal.id}})).endedAt).toBeTruthy();
    expect((await read(b.alert.id)).status).toBe("pending");
  }finally{
    await prisma.incident.deleteMany({where:{OR:[{id:{in:ids}},{businessName:{in:["待归属 · "+host,"待归属 · "+ip]}}]}});
    await prisma.externalAlert.deleteMany({where:{host:{in:[host,ip]}}});
    await prisma.asset.deleteMany({where:{id:{in:[wire.id,log.id]}}});
    await prisma.agentNode.delete({where:{id:agent.id}});
  }
},30000);
