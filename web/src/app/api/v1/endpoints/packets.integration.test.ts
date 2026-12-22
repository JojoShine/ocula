import {randomUUID} from "node:crypto";
import {it,expect,vi} from "vitest";
import {GET,POST} from "./[id]/packets/route";
import {visibleResponseMatches} from "@/lib/request-packet";
import {POST as ingest} from "../ingest/batch/route";
import {POST as create} from "../agents/route";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {approval,reportingCatalog} from "@/lib/agent-reporting";
import prisma from "@/lib/prisma";
import {GET as resources} from "../assets/route";
import {reserveSamples} from "@/lib/endpoint-samples";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("separates ordinary visits, masked packets and scoped audited business values",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  vi.stubEnv("OCULA_VAULT_KEY",process.env.OCULA_VAULT_KEY||randomUUID());
  try{
    const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
    const url="http://localhost/api/v1/";
    const post=(data:object,token?:string)=>new Request(url,{method:"POST",headers:{"content-type":"application/json",
      ...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data)});
    const {agent,token}=await (await create(post({mode:"unified",name:randomUUID()}))).json();
    const host=randomUUID()+".example.test";
    const system=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/shop"}]}});
    const businessIds=[system.id],policy=approval(await reportingCatalog(prisma,businessIds),businessIds)!;
    const collectionPolicy={network:true,logs:true,host:true,discovery:true,reporting:{
      passive:false,packets:true,businessIds,fingerprint:policy.fingerprint,revision:"test"}};
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy}});
    const hit={host,method:"POST",occurredAt:new Date().toISOString(),statusCode:200,authType:"bearer",hasPacket:true,
      rawPath:"/shop/items",normalizedPath:"/shop/items",findings:[{direction:"query",jsonPath:"$.query.value",dataType:"jwt",level:"L4"}]};
    const batch=await ingest(post({mode:"unified",events:[hit]},token));
    const {business}=await batch.json();
    expect(business).toHaveLength(1);
    const evidenceId=business[0].id;
    const packet={requestHeaders:{"content-type":"application/x-www-form-urlencoded"},responseHeaders:{},
      requestBody:"sortBy=created&password=%5Bfiltered%5D",queryString:"status=approved&token=%5Bfiltered%5D",
      responseBody:JSON.stringify({data:{menuName:"订单管理",phone:"13800138000",session:"[filtered]"},
        rows:Array.from({length:20},(_,i)=>({mobile:String(13800000000+i),
          params:i===0?"13900000001":i===1?"备注 13900000002":"[filtered]"})),
        other:{params:"13900000003"},"rows[0].params":"13900000004"}),truncated:false};
    const receipt=await ingest(post({businessEvidence:[{id:evidenceId,packet}]},token));
    expect(await receipt.json()).toEqual({stored:1});
    const row=await prisma.factEvidence.findUniqueOrThrow({where:{id:evidenceId},include:{fact:true}});
    const other=await prisma.apiEndpoint.create({data:{assetId:row.fact.assetId,normalizedPath:"/shop/else",method:"GET"}});
    const context=(id=row.fact.endpointId)=>({params:Promise.resolve({id})});
    const get=(view="")=>GET(new Request(url+view,{headers:{cookie}}),context());
    const reveal={evidenceId,mode:"business"};
    expect((await GET(new Request(url),context())).status).toBe(401);
    expect((await POST(post(reveal,token),context())).status).toBe(401);
    const member=post(reveal);
    member.headers.set("cookie",SESSION_COOKIE_NAME+"="+createSessionToken("member",300,Date.now(),{memberId:"team",revision:1}));
    expect((await GET(member,context())).status).toBe(401);
    expect((await POST(member,context())).status).toBe(401);
    const foreign=post(reveal);
    foreign.headers.set("sec-fetch-site","cross-site");
    expect((await POST(foreign,context())).status).toBe(403);
    expect((await POST(post(reveal),context(other.id))).status).toBe(404);
    const list=await (await get()).json();
    expect(list.rows[0].state).toBe("packet");
    expect(list.counts.packets).toBe(1);
    expect(list.rows[0]).not.toHaveProperty("request");
    const detailUrl="?evidenceId="+encodeURIComponent(evidenceId);
    expect((await (await get(detailUrl)).json()).request).toBeDefined();
    expect((await GET(new Request(url+detailUrl,{headers:{cookie}}),context(other.id))).status).toBe(404);
    const riskUrl=url+"facts/"+row.factId+"?evidenceId="+encodeURIComponent(evidenceId);
    const {GET:factDetail}=await import("../facts/[id]/route");
    const {fact}=await (await factDetail(new Request(url+"facts/"+row.factId+"?masked=1",{headers:{cookie}}),context(row.factId))).json();
    expect(fact).toMatchObject({endpointId:row.fact.endpointId,evidences:[{id:evidenceId,packetAvailable:true,rawPacket:null}]});
    expect(JSON.stringify(fact)).not.toMatch(/订单管理|13800138000|ciphertext/);
    const one=await factDetail(new Request(riskUrl,{headers:{cookie}}),context(row.factId));
    expect(one.headers.get("cache-control")).toContain("no-store");
    expect(await one.json()).toMatchObject({evidence:{id:evidenceId,maskedRequestJson:expect.any(Object)}});
    expect((await factDetail(new Request(riskUrl,{headers:{cookie}}),context("unrelated"))).status).toBe(404);
    expect(JSON.stringify(list)).not.toMatch(/订单管理|approved|13800138000|ciphertext/);
    const inventory=async(filter="")=>(await resources(new Request(url+"assets?view=resources&assetId="+row.fact.assetId+"&packet="+filter,{headers:{cookie}}))).json();
    const light=await (await resources(new Request(url+"assets?view=resources&assetId="+row.fact.assetId+"&pageSize=1&business="+system.id+"&path=items",{headers:{cookie}}))).json();
    expect(light).not.toHaveProperty("coverage");
    expect(light.businesses).toContainEqual({id:system.id,name:host});
    expect(light.rows).toMatchObject([{id:row.fact.endpointId,packet:{status:"ready"}}]);
    const ready=await inventory("ready");
    expect(ready.coverage).toMatchObject({total:2,ready:1});
    expect(ready.rows).toMatchObject([{id:row.fact.endpointId,packet:{status:"ready"}}]);
    expect(JSON.stringify(ready)).not.toMatch(/订单管理|approved|13800138000|ciphertext/);
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{network:true}}});
    expect((await inventory("off")).rows).toContainEqual(expect.objectContaining({
      id:row.fact.endpointId,packet:expect.objectContaining({reason:expect.stringContaining("未开启「风险原文补传」")}),
    }));
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy}});
    const visits=async()=>(await (await get("?view=visits")).json()).rows;
    expect(await visits()).toMatchObject([{link:{id:evidenceId,rule:"风险证据"}}]);
    const preview=await POST(post({...reveal,mode:"masked"}),context());
    expect(preview.status).toBe(200);
    expect(await preview.text()).not.toMatch(/订单管理|approved|13800138000/);
    const response=await POST(post(reveal),context());
    expect(response.headers.get("cache-control")).toContain("no-store");
    const data=await response.json();
    expect(data.packet.responseBody).toContain("订单管理");
    expect(data.packet.queryString).toContain("approved");
    expect(data.packet.requestBody).toContain("created");
    expect(JSON.stringify(data)).not.toMatch(/13800138000|filtered|ciphertext/);
    const paths=["$.rows[*].mobile","$.rows[*].params"];
    expect(visibleResponseMatches(data.packet.responseBody,paths)).toEqual([]);
    const selected={evidenceId:fact.evidences[0].id,mode:"personal"};
    const personal=await POST(post(selected),context(fact.endpointId));
    expect(personal.headers.get("cache-control")).toContain("no-store");
    const shown=await personal.json();
    expect(shown.packet.responseBody).toContain("13800138000");
    expect(visibleResponseMatches(shown.packet.responseBody,paths)).toHaveLength(20);
    expect(JSON.stringify(shown)).not.toContain("1390000000");
    expect(JSON.stringify(shown)).not.toMatch(/filtered|ciphertext/);
    const reads=await prisma.auditLog.findMany({where:{targetId:evidenceId,action:"endpoint.packet.personal"}});
    expect(reads).toHaveLength(1);
    expect(JSON.stringify(reads)).not.toMatch(/订单管理|13800138000/);
    const originalMeta=row.maskedRequestJson;
    if (!originalMeta || typeof originalMeta!=="object" || Array.isArray(originalMeta)) throw new Error("Missing evidence metadata");
    const phoneRef={direction:"response_body",dataType:"cn_phone",jsonPath:"$.rows[*].params"};
    await prisma.factEvidence.update({where:{id:evidenceId},data:{maskedRequestJson:{...originalMeta,
      fieldRefs:[phoneRef,{...phoneRef,direction:"request_body",jsonPath:"$.other.params"}]}}});
    const flagged=await (await POST(post(selected),context())).json();
    expect(visibleResponseMatches(flagged.packet.responseBody,paths)).toContainEqual({path:"$.rows[0].params",value:"13900000001"});
    expect(JSON.stringify(flagged)).not.toMatch(/1390000000[234]/);
    for(const mode of ["business","masked"]){
      const masked=await POST(post({evidenceId,mode}),context());
      expect(masked.status).toBe(200);
      expect(await masked.text()).not.toContain("1390000000");
    }
    await prisma.factEvidence.update({where:{id:evidenceId},data:{maskedRequestJson:{
      businessSnapshot:true,packetSnapshot:true,phoneStats:{hits:1,paths:[phoneRef.jsonPath]},
    }}});
    const behavior=await (await POST(post(selected),context())).json();
    expect(behavior.packet.responseBody).toBe(flagged.packet.responseBody);
    await prisma.factEvidence.update({where:{id:evidenceId},data:{maskedRequestJson:originalMeta}});
    const normal={...hit,findings:[],sampleReady:true,passwordCheck:"short"};
    const send=async()=> (await ingest(post({mode:"unified",events:[{...normal,occurredAt:new Date().toISOString()}]},token))).json();
    expect((await send()).business).toBeUndefined();
    await prisma.agentNode.update({where:{id:agent.id},data:{samplePackets:true}});
    const reply=await send();
    expect(reply.business).toHaveLength(1);
    const sample=reply.business[0].id;
    expect(sample.startsWith("sample_")).toBe(true);
    const deliver=()=>ingest(post({businessEvidence:[{id:sample,packet}]},token));
    expect(await (await deliver()).json()).toEqual({stored:1});
    expect(await (await deliver()).json()).toEqual({stored:0});
    expect((await send()).business).toBeUndefined();
    const samples=await (await get("?view=samples")).json();
    expect(samples.rows[0]).toMatchObject({id:sample,passwordCheck:"short"});
    expect(JSON.stringify(samples)).not.toMatch(/订单管理|ciphertext|13800138000/);
    const comparison="?view=samples&otherThan="+row.factId;
    expect((await (await get(comparison)).json()).rows).toMatchObject([{id:sample}]);
    expect((await get("?view=samples&otherThan=unrelated")).status).toBe(404);
    const original=await prisma.endpointSample.findUniqueOrThrow({where:{id:sample}});
    await prisma.endpointSample.update({where:{id:sample},data:{visitId:row.visitId}});
    expect((await (await get(comparison)).json()).rows).toHaveLength(0);
    await prisma.endpointSample.update({where:{id:sample},data:{visitId:original.visitId}});
    const linked=await visits();
    const only=await (await get("?view=visits&linked=1")).json();
    expect(only.filtered).toBe(2);
    expect(only.rows.every((v:{link?:unknown})=>v.link)).toBe(true);
    expect(linked.filter((v:{link?:unknown})=>!!v.link)).toHaveLength(2);
    expect(linked).toContainEqual(expect.objectContaining({link:expect.objectContaining({id:sample})}));
    expect(JSON.stringify(linked)).not.toMatch(/订单管理|approved|13800138000|ciphertext/);
    const access={mode:"personal",evidenceId:sample};
    expect((await POST(post(access),context(other.id))).status).toBe(404);
    const detail=await (await POST(post(access),context())).json();
    expect(detail.packet.responseBody).toContain("13800138000");
    expect(detail.packet.responseBody).not.toContain("1390000000");
    expect(JSON.stringify(detail)).not.toContain("filtered");
    await prisma.agentNode.update({where:{id:agent.id},data:{samplePackets:false}});
    expect((await POST(post(access),context())).status).toBe(404);
    expect((await (await get("?view=visits&linked=1")).json()).filtered).toBe(1);
    await prisma.agentNode.update({where:{id:agent.id},data:{samplePackets:true}});
    const audit=await prisma.auditLog.findMany({where:{targetId:evidenceId,action:"endpoint.packet.business"}});
    expect(audit).toHaveLength(2);
    expect(JSON.stringify(audit)).not.toMatch(/订单管理|approved|1390000000/);
    await prisma.businessSystem.update({where:{id:system.id},data:{rules:[]}});
    expect((await POST(post(selected),context(fact.endpointId))).status).toBe(403);
    expect((await POST(post(reveal),context())).status).toBe(403);
    expect((await POST(post(access),context())).status).toBe(403);
    const paused=await inventory();
    expect(paused.coverage.ready).toBe(0);
    expect(JSON.stringify(paused.rows)).not.toContain("未开启「风险原文补传」");
    await prisma.businessSystem.update({where:{id:system.id},data:{rules:[{host,path:"/shop"}]}});
    const expiry=(await prisma.evidenceVault.update({where:{evidenceId},data:{expiresAt:new Date(0)}}));
    expect((await POST(post(reveal),context())).status).toBe(404);
    expect((await (await get()).json()).view).toBe("samples");
    expect((await (await get("?view=evidence")).json()).rows[0].state).toBe("expired");
    await prisma.evidenceVault.update({where:{id:expiry.id},data:{expiresAt:new Date(Date.now()+600000)}});
    await prisma.factEvidence.update({where:{id:evidenceId},data:{excludedAt:new Date()}});
    expect((await POST(post(reveal),context())).status).toBe(404);
    expect((await inventory()).coverage.ready).toBe(1);
    await prisma.factEvidence.update({where:{id:evidenceId},data:{excludedAt:null}});
    await prisma.endpointSample.update({where:{id:sample},data:{createdAt:new Date(Date.now()-16*60000)}});
    const candidate={visitId:randomUUID(),agentId:agent.id,occurredAt:new Date(),httpStatus:200,authType:"none"};
    const choices=[{...candidate,index:0,endpointId:other.id},{...candidate,index:1,endpointId:row.fact.endpointId!}].reverse();
    const winners=await Promise.all([reserveSamples(prisma,choices,1),reserveSamples(prisma,choices,1)]);
    expect(winners.flat().map(s=>s.index).sort()).toEqual([0,1]);
    expect(await reserveSamples(prisma,choices,1)).toEqual([]);
    await prisma.endpointSample.deleteMany({where:{id:{in:winners.flat().map(s=>s.id)}}});
    expect(await reserveSamples(prisma,choices,1)).toMatchObject([{index:0}]);
    await prisma.endpointSample.deleteMany({where:{endpointId:other.id}});

    // Watch hits get risk receipts even when ordinary sampling is disabled.
    const watch={...normal,rawPath:"/shop/check",normalizedPath:"/shop/check",
      findings:[{direction:"query",jsonPath:"$.query.phone",dataType:"cn_phone",level:"L3"}]};
    const sendBatch=async(events:unknown[])=>{
      const response=await ingest(post({mode:"unified",events},token));
      expect(response.status).toBe(200);
      return (await response.json()).business;
    };
    const active={...hit,rawPath:"/shop/active",normalizedPath:"/shop/active",sampleReady:true};
    await prisma.agentNode.update({where:{id:agent.id},data:{samplePackets:false}});
    const requests=await sendBatch([watch,active,{...watch,hasPacket:false,rawPath:"/shop/empty",normalizedPath:"/shop/empty"},
      {...watch,rawPath:"/outside",normalizedPath:"/outside"}]);
    expect(requests).toHaveLength(2);
    for(const index of [0,1])expect(requests).toContainEqual({index,id:expect.not.stringMatching(/^sample_/),packet:true});
    const watchEvidence=await prisma.factEvidence.findUniqueOrThrow({where:{id:requests.find((r:{index:number})=>r.index===0).id},include:{fact:true}});
    expect(watchEvidence.fact.status).toBe("observing");
    expect(await (await ingest(post({businessEvidence:[{id:watchEvidence.id,packet}]},token))).json()).toEqual({stored:1});
    const watchLinks=await (await GET(new Request(url+"?view=visits&linked=1",{headers:{cookie}}),context(watchEvidence.fact.endpointId))).json();
    expect(watchLinks.rows).toMatchObject([{id:watchEvidence.visitId,link:{id:watchEvidence.id,rule:"风险证据"}}]);
    await prisma.agentNode.update({where:{id:agent.id},data:{samplePackets:true}});
    expect(await sendBatch([{...watch,occurredAt:new Date().toISOString()}])).toMatchObject([{index:0,packet:true}]);
    const ordinary={...normal,rawPath:"/shop/mixed",normalizedPath:"/shop/mixed"};
    const mixed=await sendBatch([{...ordinary,statusCode:500},ordinary,{...ordinary,statusCode:403}]);
    expect(mixed.map((r:{index:number})=>r.index)).toEqual([0,1]);
    expect(await (await ingest(post({businessEvidence:mixed.map((r:{id:string})=>({id:r.id,packet}))},token))).json()).toEqual({stored:2});
    expect(await sendBatch([{...ordinary,statusCode:404},{...ordinary,statusCode:201}])).toBeUndefined();
    // New endpoints can use the remaining receipt slots beyond the refresh budget.
    const first=Array.from({length:21},(_,i)=>{
      const path="/shop/check-"+String.fromCharCode(97+i);
      return {...normal,rawPath:path,normalizedPath:path};
    });
    const initial=await sendBatch(first);
    expect(initial).toHaveLength(first.length);
    const ids=initial.map((r:{id:string})=>r.id);
    await prisma.endpointSample.updateMany({where:{id:{in:ids}},
      data:{createdAt:new Date(Date.now()-16*60000),expiresAt:new Date(Date.now()+60000)}});
    const refresh=await sendBatch(first);
    expect(refresh).toHaveLength(20);
    await prisma.endpointSample.deleteMany({where:{agentId:agent.id,endpointId:{not:row.fact.endpointId!}}});
  }finally{vi.unstubAllEnvs();}
},20000);
