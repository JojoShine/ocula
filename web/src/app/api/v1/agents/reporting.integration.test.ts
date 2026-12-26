import {randomUUID} from "node:crypto";
import {expect,it,vi} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {approval,reportingOptions,reportingConfig} from "@/lib/agent-reporting";
import {desiredPolicy} from "@/lib/agent-policy";
import prisma from "@/lib/prisma";
import {POST as create} from "./route";
import {GET,PATCH} from "./[id]/reporting/route";
import {PATCH as modules} from "./[id]/route";
import {POST as heartbeat} from "./heartbeat/route";

it("requires exact host and prefix and pins the authorized scope",()=>{
  const rules=[{host:"demo.test"},{path:"/a"},{host:"demo.test",path:"/a",port:81},{host:"demo.test",path:"/a/../x"}];
  const options=reportingOptions([{id:"a",name:"test",rules}]);
  expect(approval(options,["a"])?.scopes).toEqual([rules[2]]);
  expect(approval(options,["a","b"])).toBeNull();
  expect(approval(options,[])).toBeNull();
  expect(reportingConfig({reporting:{invalid:true}})?.packets).toBe(false);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("authorizes each stream independently and pauses after scope changes",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  vi.stubEnv("OCULA_VAULT_KEY",randomUUID());
  const url="http://localhost/api/v1/agents";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request(url,{method:"POST",headers:{
    "content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data)});
  const mode="unified";
  const {agent,token}=await (await create(post({mode,name:randomUUID()}))).json();
  const host=randomUUID()+".example.test";
  const system=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/shop"}]}});
  const ctx={params:Promise.resolve({id:agent.id})};
  const pulse=async()=> (await heartbeat(post({mode,version:"0.4.8",stats:{reporting:{
    https:true,revision:"",passive:0,packets:0,lastPassive:0,lastPacket:0,errors:0}}},token))).json();
  const read=async()=> (await (await GET(new Request(url,{headers:{cookie}}),ctx)).json()).draft;
  const policy={...desiredPolicy(null),network:true};
  try {
    expect((await GET(new Request(url),ctx)).status).toBe(401);
    const input={...await read(),passive:true,businessIds:[system.id]};
    expect((await PATCH(post(input),ctx)).status).toBe(409);
    await modules(post(policy),ctx);
    expect((await pulse()).reporting).toBeUndefined();
    expect((await PATCH(post({...input,businessIds:[]}),ctx)).status).toBe(400);
    expect((await PATCH(post(input),ctx)).status).toBe(200);
    expect((await PATCH(post(input),ctx)).status).toBe(409);
    expect((await pulse()).reporting).toMatchObject({passive:true,packets:false,scopes:[{host,path:"/shop"}]});
    await modules(post({...policy,host:false}),ctx);
    expect((await pulse()).reporting.passive).toBe(true);
    const packets={...await read(),passive:false,packets:true};
    expect((await PATCH(post(packets),ctx)).status).toBe(200);
    expect((await PATCH(post({samplePackets:true}),ctx)).status).toBe(409);
    await prisma.agentNode.update({where:{id:agent.id},data:{version:"0.5.5"}});
    expect((await PATCH(post({samplePackets:true}),ctx)).status).toBe(200);
    expect((await PATCH(post({samplePackets:false}),ctx)).status).toBe(200);
    expect((await pulse()).reporting).toMatchObject({passive:false,packets:true});
    await prisma.businessSystem.update({where:{id:system.id},data:{rules:[{host,path:"/other"}]}});
    expect((await pulse()).reporting).toMatchObject({passive:false,packets:false,scopes:[]});
    expect((await PATCH(post({...await read(),packets:false}),ctx)).status).toBe(200);
    expect((await pulse()).reporting).toMatchObject({passive:false,packets:false,scopes:[]});
  } finally {
    await prisma.businessSystem.delete({where:{id:system.id}});
    await prisma.agentNode.delete({where:{id:agent.id}});
    vi.unstubAllEnvs();
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("removes only deleted scopes, keeps stale approvals paused and disables the last scope",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const {POST}=await import("../businesses/route");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const remove=(id:string)=>POST(new Request("http://localhost/api/v1/businesses",{method:"POST",
    headers:{cookie,"content-type":"application/json"},body:JSON.stringify({action:"remove",id})}));
  const systems=["/a","/b"].map(path=>({id:randomUUID(),name:randomUUID(),owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host:"demo.test",path}]}))
    .sort((a,b)=>a.id<b.id?-1:1);
  const ids=systems.map(x=>x.id),options=reportingOptions(systems);
  const nodes=[ids,ids,ids.slice(1)].map((businessIds,i)=>({id:randomUUID(),mode:"unified",name:randomUUID(),
    tokenHash:randomUUID(),tokenPrefix:"test",samplePackets:true,collectionPolicy:{...desiredPolicy(null),network:true,host:false,
      reporting:{passive:true,packets:true,revision:"initial",businessIds,fingerprint:i===1?"stale":approval(options,businessIds)!.fingerprint}}}));
  const get=(index:number)=>prisma.agentNode.findUniqueOrThrow({where:{id:nodes[index].id}});
  try{
    await prisma.businessSystem.createMany({data:systems});
    await prisma.agentNode.createMany({data:nodes});
    const routes=["initial",null,"revoked"].map((packetRevision,i)=>({agentId:nodes[0].id,host:"demo.test",port:8000+i,
      businessId:ids[1],backendPrefix:"/api",publicPrefix:systems[1].rules[0].path+"/api",packetRevision}));
    await prisma.proxyRoute.createMany({data:routes});
    expect((await remove(ids[0])).status).toBe(200);
    expect(await get(0)).toMatchObject({samplePackets:true,collectionPolicy:{network:true,host:false,reporting:{
      revision:expect.not.stringMatching(/^initial$/),passive:true,packets:true,businessIds:[ids[1]],fingerprint:approval(options,[ids[1]])!.fingerprint}}});
    const retained=await prisma.proxyRoute.findMany({where:{agentId:nodes[0].id},orderBy:{port:"asc"}});
    expect(retained.map(r=>r.packetRevision)).toEqual([reportingConfig((await get(0)).collectionPolicy)?.revision,null,"revoked"]);
    expect(reportingConfig((await get(1)).collectionPolicy)?.fingerprint).toBe("");
    expect((await get(2)).collectionPolicy).toEqual(nodes[2].collectionPolicy);
    expect((await remove(ids[1])).status).toBe(200);
    expect(await get(0)).toMatchObject({samplePackets:false,collectionPolicy:{reporting:{businessIds:[],passive:false,packets:false}}});
  }finally{
    await prisma.agentNode.deleteMany({where:{id:{in:nodes.map(n=>n.id)}}});
    await prisma.businessSystem.deleteMany({where:{id:{in:ids}}});
  }
});
