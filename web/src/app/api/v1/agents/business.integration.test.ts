import { randomUUID } from "node:crypto";
import { expect,it,vi } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { businessDelivery } from "@/lib/business-evidence";
import prisma from "@/lib/prisma";
import { POST as create } from "./route";
import { POST as ingest } from "../ingest/batch/route";
import { GET as detail } from "../facts/[id]/route";
import { POST as reveal, DELETE as shred } from "../facts/[id]/evidences/[evidenceId]/reveal/route";

it("accepts typed business fields and fails closed on credential paths and free text",()=>{
  const valid=(request:object)=>businessDelivery.safeParse({businessEvidence:[{id:"test",snapshot:{request}}]}).success;
  expect(valid({page:3,"data.menuList[0].isPassword":0,"data.menuList[0].menuName":"订单管理"})).toBe(true);
  for (const bad of [{password:1},{"token.page":1},{status:"Bearer abc.def"},{title:"Bearer abc"},{page:"123456789"},
    {accessToken:"abc"},{code:"123456"},{title:"https://example.test/?token=a"},{cookie:"value"}]) expect(valid(bad)).toBe(false);
});

it("allows only validated ordinary request headers, including headers-only snapshots", () => {
  const valid = (requestHeaders: object) => businessDelivery.safeParse({
    businessEvidence: [{ id: "test", snapshot: { requestHeaders } }],
  }).success;
  expect(valid({accept:"application/json, text/plain, */*;q=0.9", "accept-language":"zh-CN,zh;q=0.9",
    "accept-encoding":"gzip, br", "content-type":"application/json; charset=UTF-8"})).toBe(true);
  for (const bad of [{}, {authorization:"Bearer fixture"}, {cookie:"sid=fixture"}, {"x-api-key":"fixture"},
    {"content-type":"application/json; token=fixture"}, {accept:"text/plain\r\n"}, {connection:"keep-alive, close"},
    {"cache-control":"no-store, secret"}, {"accept-language":"Bearer fixture"}]) expect(valid(bad)).toBe(false);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("stores only requested evidence once and decrypts it only on admin reveal",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  vi.stubEnv("OCULA_VAULT_KEY",randomUUID());
  const url="http://localhost/api/v1/";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request(url,{method:"POST",headers:{
    "content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data)});
  const mode="unified";
  const newAgent=async()=>{
    const {agent,token}=await (await create(post({mode,name:randomUUID()}))).json();
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{network:true,logs:true,host:true,discovery:true}}});
    return token;
  };
  try {
    const token=await newAgent(), other=await newAgent();
    const hit={host:randomUUID()+".example.test",occurredAt:new Date().toISOString(),method:"GET",statusCode:200,
      rawPath:"/api/data",normalizedPath:"/api/data",authType:"bearer",hasBusiness:true};
    const finding={direction:"query",jsonPath:"$.query.value",dataType:"jwt",level:"L4"};
    const batch=await ingest(post({mode,events:[hit,{...hit,findings:[finding]}]},token));
    const {business}=await batch.json();
    expect(business).toEqual([{id:expect.any(String),index:1}]);
    const id=business[0].id;
    const delivery={businessEvidence:[{id,snapshot:{requestHeaders:{"accept-encoding":"gzip, br"},request:{"filters.pageIndex":3},response:{menuName:"订单管理"}}}]};
    expect(await (await ingest(post(delivery,other))).json()).toEqual({stored:0});
    expect(await (await ingest(post(delivery,token))).json()).toEqual({stored:1});
    expect(await (await ingest(post(delivery,token))).json()).toEqual({stored:0});
    const row=await prisma.factEvidence.findUniqueOrThrow({where:{id},include:{vault:true}});
    expect(row.vault?.expiresAt).toBeTruthy();
    expect(JSON.stringify(row)).not.toContain("订单管理");
    expect(JSON.stringify(row)).not.toContain("gzip, br");
    const params=Promise.resolve({id:row.factId,evidenceId:id});
    const res=await detail(new Request(url,{headers:{cookie}}),{params});
    const dto=await res.json();
    expect(dto.fact.evidences[0]).toMatchObject({businessAvailable:true,rawPacket:null});
    expect(JSON.stringify(dto)).not.toContain("订单管理");
    expect(JSON.stringify(dto)).not.toContain("gzip, br");
    expect((await reveal(post({},other),{params})).status).toBe(401);
    const response=await reveal(post({}),{params});
    expect(response.headers.get("cache-control")).toBe("no-store");
    const {raw}=await response.json();
    expect(raw.responseBody).toContain("订单管理");
    expect(raw.requestHeaders).toEqual({"accept-encoding":"gzip, br"});
    expect(JSON.parse(raw.requestBody)).toEqual({"filters.pageIndex":3});
    expect(await prisma.auditLog.count({where:{targetId:id,action:"evidence.reveal_raw"}})).toBe(1);
    expect((await shred(post({}),{params})).status).toBe(200);
    expect((await reveal(post({}),{params})).status).toBe(404);
    expect(await (await ingest(post(delivery,token))).json()).toEqual({stored:0});
  } finally { vi.unstubAllEnvs(); }
});
