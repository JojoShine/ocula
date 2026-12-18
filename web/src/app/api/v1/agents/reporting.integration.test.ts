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
