import {randomUUID} from "node:crypto";
import {expect,it,vi} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import prisma from "@/lib/prisma";
import {POST as create} from "../route";
import {POST as heartbeat} from "../heartbeat/route";
import {POST} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("only the authorized agent can answer a live, audited admin request once",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(body:object,token?:string)=>new Request("https://localhost/api/v1/agents/log-evidence",{method:"POST",
    headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(body)});
  const mode="unified";
  const node=async()=> (await create(post({mode,name:randomUUID()}))).json();
  const {agent,token}=await node(),other=await node();
  const policy={host:true,logs:true,network:false,discovery:false,nginxErrors:true};
  const pulse=async()=> (await heartbeat(post({mode,stats:{logEvidence:true}},token))).json();
  const query={agentId:agent.id,metric:"nginxTimeout"};
  try{
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:policy}});
    const anonymous=post(query);anonymous.headers.delete("cookie");
    expect((await POST(anonymous)).status).toBe(401);
    expect((await POST(post({...query,metric:"/etc/passwd"}))).status).toBe(400);
    expect((await POST(post(query))).ok).toBe(false);
    await pulse();
    expect((await POST(post({...query,metric:"dockerDB"}))).status).toBe(403);
    const pending=POST(post(query));
    let id="";
    await vi.waitFor(async()=>{id=(await pulse()).logEvidence?.id;expect(id).toBeTruthy()});
    const answer={id,items:[{source:"/var/log/nginx/error.log",lines:["before","upstream timed out, client: PRIVATE","after"],hit:1}]};
    expect((await POST(post(answer,other.token))).ok).toBe(false);
    expect((await POST(post(query))).status).toBe(409);
    expect((await POST(post(answer,token))).ok).toBe(true);
    expect((await POST(post(answer,token))).ok).toBe(false);
    const result=await pending;
    expect(result.headers.get("cache-control")).toContain("no-store");
    expect((await result.json()).items[0].lines).toEqual(answer.items[0].lines);
    const audits=await prisma.auditLog.findMany({where:{targetId:agent.id,action:"agent.logEvidence"}});
    expect(audits).toHaveLength(1);
    expect(JSON.stringify([audits,await prisma.agentNode.findUnique({where:{id:agent.id}})])).not.toContain("PRIVATE");
  }finally{await prisma.agentNode.deleteMany({where:{id:{in:[agent.id,other.agent.id]}}});}
});

it("links the observed public path or Docker port only to matching proxy routes",async()=>{
  const {associate}=await import("@/lib/log-evidence");
  const routes=["/app/api","/other"].map(publicPrefix=>({port:5002,publicPrefix,host:"demo.test",business:{name:"demo"}}));
  const item={source:"/var/log/nginx/error.log",hit:0,lines:['upstream timed out, request: "POST /app/api/list?x=1 HTTP/1.1", upstream: "http://127.0.0.1:5002/list", host: "demo.test"']};
  expect(associate(item,"nginxTimeout",routes)).toEqual(["demo · demo.test/app/api → :5002"]);
  expect(associate({...item,ports:[5002]},"dockerDB",routes)).toHaveLength(2);
  expect(associate({...item,ports:[4000]},"dockerDB",routes)).toEqual([]);
  expect(associate(item,"serviceFailures",routes)).toEqual([]);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("archives only live scoped hits, merges retries and expires encrypted evidence",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(body:object,token?:string)=>new Request("https://localhost/api/v1/agents/log-evidence",{method:"POST",
    headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(body)});
  const mode="unified",node=async()=> (await create(post({mode,name:randomUUID()}))).json();
  const {agent,token}=await node(),other=await node();
  const policy={host:true,logs:true,network:false,discovery:false,nginxErrors:true};
  const pulse=async(n:number)=> (await heartbeat(post({mode,stats:{logEvidence:true,host:{interface:"",disk:"",values:{cores:2},
    serviceLogs:{nginx:{nginxTimeout:n,nginxRefused:0,nginxBroken:0}}}}},token))).json();
  const read=async()=>POST(post({agentId:agent.id,archive:"service"}));
  try{
    await prisma.agentNode.updateMany({where:{id:{in:[agent.id,other.agent.id]}},data:{collectionPolicy:policy}});
    expect((await pulse(1)).captureAlerts??[]).toHaveLength(0);
    const [alert]=(await pulse(3)).captureAlerts;
    expect(alert.metric).toBe("nginxTimeout");
    const entry=(line:string)=>({source:"/var/log/nginx/error.log",lines:["PRIVATE "+line],hit:0});
    const at=Date.now()-1000;
    const upload={alertId:alert.id,metric:alert.metric,counts:[{at,hits:3}],first:entry("first"),latest:entry("last")};
    expect((await POST(post(upload,other.token))).ok).toBe(false);
    expect((await POST(post(upload,token))).ok).toBe(true);
    expect((await POST(post(upload,token))).ok).toBe(true);
    expect((await POST(post({...upload,counts:[...upload.counts,{at:at+100,hits:2}],latest:entry("new")},token))).ok).toBe(true);
    await pulse(0);
    expect((await POST(post(upload,token))).ok).toBe(false);
    const response=await read();
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(await response.json()).toMatchObject({records:[{hits:5,items:[entry("first"),entry("new")]}]});
    const where={alertId:alert.id};
    const rows=await prisma.hostLogEvidence.findMany({where});
    expect(rows).toHaveLength(2);
    expect(JSON.stringify([rows,await prisma.auditLog.findMany({where:{targetId:agent.id}}),
      await prisma.agentNode.findUnique({where:{id:agent.id}})])).not.toContain("PRIVATE");
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{...policy,nginxErrors:false}}});
    expect(await (await read()).json()).toMatchObject({records:[]});
    await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:policy}});
    await prisma.hostLogEvidence.updateMany({where,data:{expiresAt:new Date(0)}});
    expect(await (await read()).json()).toMatchObject({records:[]});
  }finally{await prisma.agentNode.deleteMany({where:{id:{in:[agent.id,other.agent.id]}}});}
});
