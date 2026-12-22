import {it,expect} from "vitest";
import {randomUUID} from "node:crypto";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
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
