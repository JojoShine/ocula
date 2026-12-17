import {randomUUID} from "node:crypto";
import {expect,it,vi} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {decryptRawPayload,revealBatchPersistentRawEvidence} from "@/lib/ephemeral-vault";
import {packetScope,riskPacket,displayPacket} from "@/lib/risk-packet";
import prisma from "@/lib/prisma";
import {POST as create} from "./route";
import {POST as ingest} from "../ingest/batch/route";
import {GET as detail} from "../facts/[id]/route";
import {POST as reveal, DELETE as shred} from "../facts/[id]/evidences/[evidenceId]/reveal/route";

const packet={
  requestHeaders:{"content-type":"application/json"},responseHeaders:{"content-type":"application/json"},
  queryString:"q=fixturevalue&token=%5Bfiltered%5D",requestBody:'{"order":"fixturevalue","password":"[filtered]"}',
  responseBody:'{"rows":[{"phone":"13800138000","key":"[filtered]"}]}',truncated:false,
};
it("rejects credentials, opaque data, oversize and out-of-scope payloads",()=>{
  expect(riskPacket.safeParse(packet).success).toBe(true);
  for(const change of [{queryString:"access_token=fixturevalue"},{requestHeaders:{cookie:"sid=fixturevalue"}},
    {responseHeaders:{"set-cookie":"sid=fixturevalue"}},{requestBody:'{"outer":[{"passwd":"fixturevalue"}]}'},
    {responseBody:'{"outer":{"a":"Bearer fixturevalue"}}'},{responseBody:"text"},{requestBody:"x".repeat(65537)}]){
    expect(riskPacket.safeParse({...packet,...change}).success).toBe(false);
  }
  const rules=[{host:"demo.test",path:"/app",port:81}];
  expect(packetScope(rules,"demo.test","/app/list",81)).toBe(true);
  expect(packetScope(rules,"demo.test","/apple",81)).toBe(false);
  expect(packetScope(rules,"demo.test","/app/../other",81)).toBe(false);
  expect(packetScope(rules,"demo.test","/app/list",80)).toBe(false);
  expect(packetScope(rules,"other.test","/app/list",81)).toBe(false);
  const display=displayPacket({maskedOnly:true,...packet,requestSnippet:"fixturevalue"});
  expect(JSON.stringify(display)).not.toMatch(/fixturevalue|13800138000/);
  expect(display.responseBody).toContain("phone");
});
it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("stores approved risk pairs encrypted once and masks all browser responses",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  vi.stubEnv("OCULA_VAULT_KEY",randomUUID());
  const url="http://localhost/api/v1/";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request(url,{method:"POST",headers:{
    "content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data)});
  const mode="unified";
  async function newAgent(){
    const {agent,token}=await (await create(post({mode,name:randomUUID()}))).json();
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{network:true,logs:true,host:true,discovery:true}}});
    return {id:agent.id,token};
  }
  try{
    const a=await newAgent(),b=await newAgent(),host=randomUUID()+".example.test";
    vi.stubEnv("OCULA_PACKET_AGENT_IDS",a.id+","+b.id);
    const system=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/shop"}]}});
    const hit={host,occurredAt:new Date().toISOString(),method:"POST",statusCode:200,
      rawPath:"/shop/items",normalizedPath:"/shop/items",authType:"bearer",hasPacket:true};
    const findings=[{direction:"query",jsonPath:"$.query.value",dataType:"jwt",level:"L4"}];
    const batch=await ingest(post({mode,events:[hit,{...hit,findings},{...hit,rawPath:"/other",normalizedPath:"/other",findings}]},a.token));
    const {business}=await batch.json();
    expect(business).toEqual([{id:expect.any(String),index:1,packet:true}]);
    const id=business[0].id;
    const delivery={businessEvidence:[{id,packet}]};
    const send=async(token:string)=>(await ingest(post(delivery,token))).json();
    expect(await send(b.token)).toEqual({stored:0});
    const original=await prisma.factEvidence.findUniqueOrThrow({where:{id}});
    const metadata=original.maskedRequestJson;
    if(!metadata || typeof metadata!=="object" || Array.isArray(metadata))throw new Error("missing evidence metadata");
    await prisma.factEvidence.update({where:{id},data:{maskedRequestJson:{...metadata,businessPendingUntil:Date.now()-1}}});
    expect(await send(a.token)).toEqual({stored:0});
    await prisma.factEvidence.update({where:{id},data:{maskedRequestJson:metadata}});
    await prisma.businessSystem.update({where:{id:system.id},data:{rules:[]}});
    expect(await send(a.token)).toEqual({stored:0});
    await prisma.businessSystem.update({where:{id:system.id},data:{rules:[{host,path:"/shop"}]}});
    expect(await send(a.token)).toEqual({stored:1});
    expect(await send(a.token)).toEqual({stored:0});
    const row=await prisma.factEvidence.findUniqueOrThrow({where:{id},include:{vault:true}});
    expect(JSON.stringify(row)).not.toMatch(/fixturevalue|13800138000/);
    expect(row.vault?.expiresAt?.getTime()).toBeLessThanOrEqual(Date.now()+86400000);
    expect(decryptRawPayload(row.vault!)).toMatchObject(packet);
    const params=Promise.resolve({id:row.factId,evidenceId:id});
    const dto=await (await detail(new Request(url,{headers:{cookie}}),{params})).json();
    expect(dto.fact.evidences[0]).toMatchObject({packetAvailable:true,businessAvailable:false,rawPacket:null});
    expect(JSON.stringify(dto)).not.toMatch(/fixturevalue|13800138000/);
    expect((await reveal(post({},a.token),{params})).status).toBe(401);
    const response=await reveal(post({}),{params});
    expect(response.headers.get("cache-control")).toBe("no-store");
    const display=await response.json();
    expect(JSON.stringify(display)).not.toMatch(/fixturevalue|13800138000/);
    expect(display.raw.responseBody).toContain("已遮蔽");
    expect(JSON.stringify((await revealBatchPersistentRawEvidence([id])).get(id))).not.toMatch(/fixturevalue|13800138000/);
    expect((await shred(post({}),{params})).status).toBe(200);
    expect((await reveal(post({}),{params})).status).toBe(404);
  } finally{vi.unstubAllEnvs();}
});
