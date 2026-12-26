import {it,expect,vi} from "vitest";
import {randomUUID,randomBytes} from "node:crypto";
import {writeFile,unlink} from "node:fs/promises";
import {tmpdir} from "node:os";
import prisma from "@/lib/prisma";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {approval,reportingOptions} from "@/lib/agent-reporting";
import {digest} from "@/lib/external-alerts";
import {GET,POST} from "./route";
import {ACTIONABLE_FACT_WHERE} from "@/lib/fact-eligibility";
import {UTF8_WATCH} from "@/lib/external-guidance";
import {GET as detail} from "../facts/[id]/route";
import {POST as packet} from "../endpoints/[id]/packets/route";

vi.mock("@/lib/passive-http",async importOriginal=>({
  ...await importOriginal<typeof import("@/lib/passive-http")>(),
  directory:(await import("node:os")).tmpdir(),
}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1").each([
  {provider:"crs",title:"测试标题",watch:false},
  {provider:"zap",title:"异地示例开放",watch:false},
  {provider:"crs",title:"异地示例开放",watch:true},
] as const)("$provider keeps exact filtered hits, watch=$watch, enforces access and same-visit samples",async ({provider,title,watch})=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",path="/orders",method="POST",at=new Date();
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const token="ocula_feed_"+randomBytes(32).toString("hex");
  const system=await prisma.businessSystem.create({data:{name:uid,owner:"test",unit:"test",importance:"normal",
    environment:"test",rules:[{host,path}]}});
  const businessIds=[system.id];
  const fingerprint=approval(reportingOptions([system]),businessIds)!.fingerprint;
  const policy={network:true,host:true,logs:false,discovery:false,reporting:{packets:true,passive:true,businessIds,revision:uid,fingerprint}};
  const agent=await prisma.agentNode.create({data:{name:uid,tokenPrefix:"test",tokenHash:uid,mode:"unified",samplePackets:true,collectionPolicy:policy}});
  const asset=await prisma.asset.create({data:{host,inventoryExcluded:false,exposure:"public"}});
  const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method,normalizedPath:path,observedPort:80}});
  const file=tmpdir()+"/"+uid+".json";
  const report=provider==="crs"
    ?{transaction:{unique_id:uid,time_stamp:at,request:{method,uri:path,headers:{Host:host}},
      response:{http_code:200},messages:[{details:{ruleId:"941310",severity:"2",variable:"ARGS:title"}}]}}
    :{"@generated":at,site:[{"@host":host,alerts:[{pluginid:"10021",riskcode:"1",
      instances:[{method,uri:"http://"+host+path,param:"title"}]}]}]};
  const feed=async()=>POST(new Request("http://localhost/api/v1/external-alerts?provider="+provider,{method:"POST",
    headers:{authorization:"Bearer "+token,"content-type":"application/json"},
    body:JSON.stringify([{_oculaRef:uid+":0",...report}])}));
  try{
    await prisma.alertFeed.create({data:{provider,tokenHash:digest(token)}});
    await prisma.apiVisit.create({data:{id:uid,agentId:agent.id,endpointId:ep.id,occurredAt:at,httpStatus:200,
      fingerprint:uid,observedBy:["network"],bytes:50,sensitive:0,hashes:[],resumed:false,anonymous:false,incomplete:false,alerts:[]}});
    await writeFile(file,JSON.stringify([{at,agentId:agent.id,visitId:uid,method,host,path,status:200,
      requestHeaders:{"content-type":"application/json"},responseHeaders:{},request:{title},response:{success:true,code:200}}]),{flag:"wx",mode:0o600});
    expect(await (await feed()).json()).toMatchObject({added:1});
    expect(await (await feed()).json()).toMatchObject({added:0});
    const e=await prisma.factEvidence.findFirstOrThrow({where:{visitId:uid},include:{vault:true,fact:true}});
    expect(e.fact.occurrenceCount).toBe(1);
    expect(e.httpStatus).toBe(200);
    expect(e.vault?.ciphertext).toBeTruthy();
    expect(JSON.stringify(e)).not.toContain(title);
    expect(e.fact.status).toBe(watch?"observing":"open");
    expect(await prisma.riskFact.count({where:{...ACTIONABLE_FACT_WHERE,assetId:asset.id}})).toBe(watch?0:1);
    const timeline=async()=> (await (await detail(new Request("http://localhost",{headers:{cookie}}),
      {params:Promise.resolve({id:e.factId})})).json()).fact.evidences[0];
    const location=provider==="crs"?"请求参数 · title · 请求 1 条规则 · 参考分 5":"请求参数 · title";
    expect(await timeline()).toMatchObject({external:{packetId:e.id,location},packetAvailable:true});
    const read=(evidenceId:string,mode="masked")=>packet(new Request("http://localhost",{method:"POST",
      headers:{cookie,"content-type":"application/json"},body:JSON.stringify({evidenceId,mode,externalEvidenceId:e.id})}),
      {params:Promise.resolve({id:ep.id})});
    expect(await (await read(e.id)).json()).toMatchObject({packet:{requestBody:JSON.stringify({title:"[已遮蔽]"})}});
    expect(await (await read(e.id,"business")).text()).toContain(title);
    if(watch){
      expect(e.fact.severity).toBe("low");
      expect(await timeline()).toMatchObject({summary:{riskReview:{confidence:"watch"}}});
      const list=await (await GET(new Request("http://localhost/api/v1/external-alerts?provider=crs&status=linked",{headers:{cookie}}))).json();
      expect(list.cards).not.toContain("crs");
      expect(list.rows).toContainEqual(expect.objectContaining({host,level:"critical",fact:expect.objectContaining({rule:{code:UTF8_WATCH}})}));
      // A later summary on the same target with no verified value must still be reviewed.
      const next={transaction:{unique_id:randomUUID(),time_stamp:new Date(),request:{method,uri:path,headers:{Host:host}},
        response:{http_code:200},messages:[{details:{ruleId:"941310",severity:"2",variable:"ARGS:title"}}]}};
      const imported=await POST(new Request("http://localhost/api/v1/external-alerts?provider=crs",{method:"POST",
        headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:JSON.stringify([next])}));
      expect(await imported.json()).toMatchObject({added:1});
      const {reconcileAlerts}=await import("@/lib/external-triage");
      await prisma.$transaction(tx=>reconcileAlerts(tx,new Date()));
      expect(await prisma.riskFact.count({where:{...ACTIONABLE_FACT_WHERE,assetId:asset.id}})).toBe(1);
      expect(await prisma.riskFact.findUnique({where:{id:e.factId}})).toMatchObject({status:"observing",occurrenceCount:1});
    }
    expect(await prisma.auditLog.count({where:{targetId:e.id,action:{startsWith:"endpoint.packet."}}})).toBe(2);
    const sample=await prisma.endpointSample.create({data:{id:"sample_"+uid,agentId:agent.id,endpointId:ep.id,visitId:randomUUID(),
      authType:"unknown",httpStatus:200,occurredAt:at,expiresAt:new Date(Date.now()+60000),
      iv:e.vault!.iv,authTag:e.vault!.authTag,ciphertext:e.vault!.ciphertext}});
    expect((await read(sample.id)).status).toBe(404);
    await prisma.evidenceVault.update({where:{evidenceId:e.id},data:{expiresAt:new Date(0)}});
    expect(await timeline()).toMatchObject({unavailable:"expired",packetAvailable:false});
    await prisma.evidenceVault.delete({where:{evidenceId:e.id}});
    await prisma.factEvidence.update({where:{id:e.id},data:{maskedRequestJson:{externalAlert:"legacy"}}});
    expect(await timeline()).toMatchObject({unavailable:"uncollected",packetAvailable:false});
    await prisma.endpointSample.update({where:{id:sample.id},data:{visitId:uid}});
    expect(await timeline()).toMatchObject({external:{packetId:sample.id},packetAvailable:true});
    expect((await read(sample.id)).status).toBe(200);
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{...policy,network:false}}});
    expect((await read(sample.id)).status).toBe(403);
  }finally{
    await unlink(file);
    const alerts=await prisma.externalAlert.findMany({where:{host}});
    const facts=await prisma.riskFact.findMany({where:{assetId:asset.id}});
    await prisma.alertFeed.deleteMany({where:{tokenHash:digest(token)}});
    await prisma.auditLog.deleteMany({where:{OR:[{targetId:{in:alerts.map(a=>a.id)}},{actor:"feed."+provider},
      {detailJson:{path:["endpointId"],equals:ep.id}}]}});
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.agentNode.delete({where:{id:agent.id}});
    await prisma.businessSystem.delete({where:{id:system.id}});
    await prisma.riskRule.deleteMany({where:{id:{in:facts.map(f=>f.ruleId)},riskFacts:{none:{}}}});
  }
},30000);
