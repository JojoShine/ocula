import {it,expect} from "vitest";
import {randomUUID} from "node:crypto";
import {createSessionToken,generateAgentToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {protectedIP,address} from "@/lib/ip-guard";
import prisma from "@/lib/prisma";
import {GET,POST} from "./route";
import {POST as sync} from "./sync/route";

it("rejects ranges and protects non-public and mapped addresses",()=>{
  for(const ip of ["10.2.3.4","127.0.0.1","::1","::ffff:808:808","fc00::1","239.0.0.1","192.0.2.1"])
    expect(protectedIP(ip)).toBe(true);
  expect(address("8.8.8.8/24")).toBeNull();
  expect(address("fe80::1%lo")).toBeNull();
  expect(address("2001:4860:4860:0:0:0:0:8888")).toBe("2001:4860:4860::8888");
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("requires pairing, live trusted signals, explicit admin approval and a site-scoped receipt",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".test",ip="8.8.4.4",url="https://example.test/api/v1/ip-guard";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host,exposure:"public"}});
  const request=(body:object,headers:Record<string,string>={cookie})=>new Request(url,{method:"POST",
    headers:{"content-type":"application/json",...headers},body:JSON.stringify({host,...body})});
  const view=async()=> (await GET(new Request(url,{headers:{cookie}}))).json();
  const id=randomUUID(),occurredAt=new Date();
  const block={action:"block",mode:"both",minutes:15,ip};
  try{
    expect((await POST(request({action:"pair"},{}))).status).toBe(401);
    const {token}=await (await POST(request({action:"pair"}))).json();
    expect(token).toMatch(/^ocula_guard_/);
    const pull=(applied:string|null=null,site=host)=>sync(request({host:site,firewall:true,applied},{authorization:"Bearer "+token}));
    expect((await pull(null,"wrong.test")).status).toBe(403);
    expect((await POST(request(block))).status).toBe(409);
    expect((await pull()).status).toBe(200);
    const observations=Array.from({length:10},()=>({id:randomUUID(),assetId:asset.id,ruleCode:"SQLI_ATTACK_DETECTED",
      method:"GET",normalizedPath:"/demo",observedPort:443,sourceKind:"agent",sourceIp:ip,sourceBasis:"peer",
      occurredAt:new Date(),httpStatus:400,outcome:"attempt",reason:"test",coverage:"unknown",trace:{peerIp:ip,invalid:false,forwarded:[]}}));
    await prisma.attackObservation.createMany({data:observations.slice(1)});
    expect((await POST(request(block))).status).toBe(409);
    const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/demo"}});
    await prisma.apiVisit.create({data:{id,agentId:"test",endpointId:ep.id,occurredAt,httpStatus:400,
      fingerprint:id,observedBy:["network"],bytes:50,sensitive:0,hashes:[],resumed:false,anonymous:false,
      incomplete:false,alerts:[],ip,sourceBasis:"peer",peerIp:ip}});
    const rule=await prisma.riskRule.create({data:{code:id,name:"test",description:"test",category:"test",
      severity:"low",remediation:"test"}});
    const fact=await prisma.riskFact.create({data:{assetId:asset.id,endpointId:ep.id,ruleId:rule.id,title:"test",severity:"low"}});
    await prisma.externalAlert.create({data:{id,provider:"crs",ruleKey:"942100",level:"high",status:"linked",factId:fact.id}});
    const evidence=await prisma.factEvidence.create({data:{visitId:id,factId:fact.id,occurredAt,httpStatus:400,
      authType:"unknown",maskedRequestJson:{externalAlert:id}}});
    expect((await view()).sources).toContainEqual(expect.objectContaining({ip,host,hits:10}));
    await prisma.attackObservation.create({data:{...observations[0],evidenceId:evidence.id}});
    await prisma.factEvidence.update({where:{id:evidence.id},data:{excludedAt:new Date()}});
    expect((await POST(request(block))).status).toBe(409);
    await prisma.factEvidence.update({where:{id:evidence.id},data:{excludedAt:null}});
    expect((await view()).sources).toContainEqual(expect.objectContaining({ip,host,hits:10,direct:true}));
    expect((await (await pull()).json()).blocks).toHaveLength(0);
    expect((await POST(request(block))).status).toBe(200);
    const result=await (await pull()).json();
    expect(result.blocks).toMatchObject([{ip,mode:"both"}]);
    await pull(result.revision);
    expect((await view()).sites).toContainEqual(expect.objectContaining({host,synced:true}));
    await POST(request({action:"allow",ip}));
    expect((await (await pull()).json()).blocks).toHaveLength(0);
    expect((await POST(request(block))).status).toBe(409);
    const trusted=await prisma.guardEntry.findUniqueOrThrow({where:{host_ip:{host,ip}}});
    expect((await POST(request({action:"remove",ip,createdAt:trusted.createdAt}))).status).toBe(200);
    await prisma.attackObservation.update({where:{id:observations[0].id},data:{sourceBasis:"proxy"}});
    expect((await POST(request(block))).status).toBe(409);
    expect((await POST(request({...block,mode:"nginx"}))).status).toBe(200);
    await prisma.guardEntry.updateMany({where:{host},data:{until:new Date(0)}});
    expect((await (await pull()).json()).blocks).toHaveLength(0);
    expect((await POST(request({action:"disconnect"}))).status).toBe(200);
    expect((await pull()).status).toBe(403);
    const audit=await prisma.auditLog.findMany({where:{targetType:"guard_site",targetId:host}});
    expect(audit.length).toBe(6);
    expect(JSON.stringify(audit)).not.toContain(token);
  }finally{
    await prisma.auditLog.deleteMany({where:{targetType:"guard_site",targetId:host}});
    await prisma.externalAlert.deleteMany({where:{id}});
    await prisma.riskRule.deleteMany({where:{code:id}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("authorizes each unified node separately and retires the standalone token",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".test",url="https://example.test/api/v1/ip-guard";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host,exposure:"public"}});
  const nodes=["unified","unified","sniff"].map(mode=>({...generateAgentToken(),id:randomUUID(),mode}));
  const [a,b,c]=nodes;
  const request=(data:object,headers:Record<string,string>)=>new Request(url,{method:"POST",
    headers:{"content-type":"application/json",...headers},body:JSON.stringify({host,...data})});
  const command=(action:string,agentId?:string)=>POST(request({action,agentId},{cookie}));
  const pull=(token:string,firewall=true,applied:string|null=null)=>sync(request({firewall,applied},{authorization:"Bearer "+token}));
  const view=async()=> (await (await GET(new Request(url,{headers:{cookie}}))).json()).sites
    .find((site:{host:string})=>site.host===host);
  try{
    await prisma.agentNode.createMany({data:nodes.map(({tokenHash,tokenPrefix,id,mode})=>({tokenHash,tokenPrefix,id,mode,name:id}))});
    const ip="8.8.4.4";
    const block=()=>POST(request({action:"block",ip,mode:"both",minutes:15},{cookie}));
    const seed=(ip:string)=>prisma.attackObservation.createMany({data:Array.from({length:10},()=>({
      id:randomUUID(),assetId:asset.id,ruleCode:"SQLI_ATTACK_DETECTED",method:"GET",normalizedPath:"/test",
      observedPort:443,sourceKind:"agent",sourceIp:ip,sourceBasis:"peer",occurredAt:new Date(),httpStatus:400,
      outcome:"attempt",reason:"test",coverage:"unknown",trace:{peerIp:ip,invalid:false,forwarded:[]},
    }))});
    await seed(ip);
    const legacy=await (await command("pair")).json();
    expect((await command("bind",c.id)).status).toBe(409);
    expect((await command("bind",a.id)).status).toBe(200);
    expect((await pull(legacy.token)).status).toBe(403);
    expect((await command("pair")).status).toBe(409);
    expect((await pull(b.token)).status).toBe(403);
    expect((await command("bind",b.id)).status).toBe(200);
    const {revision}=await (await pull(a.token)).json();
    await pull(a.token,true,revision);
    expect(await view()).toMatchObject({online:false,synced:false,firewall:false});
    expect((await block()).status).toBe(409);
    await pull(b.token,true);
    expect((await block()).status).toBe(409);
    await pull(b.token,false,revision);
    expect(await view()).toMatchObject({online:true,synced:true,firewall:false});
    expect((await block()).status).toBe(409);
    await pull(b.token,true,revision);
    expect(await view()).toMatchObject({online:true,synced:true,firewall:true});
    expect((await block()).status).toBe(200);
    const policyA=await (await pull(a.token)).json();
    expect(policyA.blocks).toMatchObject([{ip,mode:"both"}]);
    expect(await (await pull(b.token)).json()).toEqual(policyA);
    const degraded=(nginxApplied:string,firewall=false)=>sync(request({firewall,nginxApplied,applied:null,
      firewallIssue:"binary"},{authorization:"Bearer "+b.token}));
    await pull(a.token,true,policyA.revision);
    expect((await degraded(policyA.revision,true)).status).toBe(400);
    await degraded(revision);
    expect(await view()).toMatchObject({nginxSynced:false,synced:false,firewall:false});
    await degraded(policyA.revision);
    expect(await view()).toMatchObject({nginxSynced:true,synced:false,firewall:false,
      nodes:expect.arrayContaining([expect.objectContaining({id:b.id,firewallIssue:"binary"})])});
    expect((await block()).status).toBe(409);
    const nextIP="8.8.8.8";
    await seed(nextIP);
    expect((await POST(request({action:"block",ip:nextIP,mode:"nginx",minutes:15},{cookie}))).status).toBe(200);
    const until=new Date(Date.now()+7*86400000);
    await prisma.guardEntry.update({where:{host_ip:{host,ip:nextIP}},data:{until}});
    const updated=await (await pull(a.token)).json();
    const leases=updated.blocks.map((b:{until:number})=>b.until-Math.floor(Date.now()/1000)).sort((a:number,b:number)=>a-b);
    expect(leases[0]).toBeGreaterThan(850);
    expect(leases[0]).toBeLessThanOrEqual(900);
    expect(leases[1]).toBeGreaterThan(86340);
    expect(leases[1]).toBeLessThanOrEqual(86400);
    expect((await prisma.guardEntry.findUniqueOrThrow({where:{host_ip:{host,ip:nextIP}}})).until).toEqual(until);
    expect(updated.blocks).toEqual(expect.arrayContaining([
      expect.objectContaining({ip,mode:"both"}),expect.objectContaining({ip:nextIP,mode:"nginx"})]));
    await pull(a.token,true,updated.revision);
    await pull(b.token,true,updated.revision);
    expect(await view()).toMatchObject({firewall:true,synced:true,nginxSynced:true});
    expect((await command("unbind",b.id)).status).toBe(200);
    expect((await pull(b.token)).status).toBe(403);
    expect((await pull(a.token)).status).toBe(200);
    await prisma.agentNode.update({where:{id:a.id},data:{status:"revoked"}});
    expect((await pull(a.token)).status).toBe(401);
    expect((await view()).online).toBe(false);
    expect((await command("unbind",a.id)).status).toBe(200);
    expect((await pull(legacy.token)).status).toBe(403);
  }finally{
    await prisma.auditLog.deleteMany({where:{targetType:"guard_site",targetId:host}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.agentNode.deleteMany({where:{id:{in:nodes.map(n=>n.id)}}});
  }
},30000);
