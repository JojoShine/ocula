import {it,expect} from "vitest";
import {randomUUID} from "node:crypto";
import prisma from "@/lib/prisma";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {GET,POST,PATCH} from "./route";
import {PATCH as confirm} from "../facts/[id]/route";
import {POST as pdf} from "../facts/[id]/report/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("restricts feed credentials, deduplicates, links to managed API and exports only after review",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const url="http://localhost/api/v1/external-alerts?provider=";
  const provider="sigma",rule_id=randomUUID(),host=rule_id+".example.org";
  const asset=await prisma.asset.create({data:{host,inventoryExcluded:false}});
  const endpoint=await prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath:"/orders",method:"GET"}});
  const input={rule_id,event_id:randomUUID(),host,method:"GET",path:"/orders?private=secret",timestamp:new Date().toISOString(),level:"critical"};
  const req=(method:string,body?:object,token?:string,key=provider)=>new Request(url+key,{method,
    headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},
    ...(body?{body:JSON.stringify(body)}:{})});
  const cmd=(v:object)=>PATCH(req("PATCH",v));
  let factId="",ruleId="";
  try{
    expect((await GET(new Request(url+provider))).status).toBe(401);
    expect((await POST(new Request(url+provider,{method:"POST"}))).status).toBe(401);
    expect((await PATCH(new Request(url+provider,{method:"PATCH"}))).status).toBe(401);
    const {token}=await(await cmd({action:"rotate",provider,revision:0})).json();
    expect(token).toBeTruthy();
    expect((await GET(req("GET",undefined,token))).status).toBe(401);
    expect((await POST(req("POST",input,token,"crs"))).status).toBe(401);
    expect((await POST(req("POST",[input,{}],token))).status).toBe(400);
    expect(await(await POST(req("POST",[input,input],token))).json()).toMatchObject({added:1,duplicates:1});
    expect(await(await POST(req("POST",input))).json()).toMatchObject({added:0,duplicates:1});
    const list=await(await GET(req("GET"))).json();
    expect(JSON.stringify(list)).not.toContain(token);
    expect(JSON.stringify(list)).not.toContain("private");
    const alert=await prisma.externalAlert.findFirstOrThrow({where:{ruleKey:rule_id}});
    expect(alert.path).toBe("/orders");
    const {id}=alert;
    const candidates=await GET(new Request(url+provider+"&candidates="+id,{headers:{cookie}}));
    expect(await candidates.json()).toMatchObject({exact:true,rows:[{id:endpoint.id}]});
    expect((await cmd({action:"revoke",provider,revision:1})).status).toBe(200);
    expect((await POST(req("POST",input,token))).status).toBe(401);
    expect((await cmd({action:"dismiss",id})).status).toBe(200);
    const link={action:"link",id,endpointId:endpoint.id};
    expect((await cmd(link)).status).toBe(409);
    expect((await cmd({action:"restore",id})).status).toBe(200);
    expect((await cmd({...link,endpointId:randomUUID()})).status).toBe(409);
    factId=(await(await cmd(link)).json()).factId;
    expect(factId).toBeTruthy();
    expect((await cmd(link)).status).toBe(409);
    const fact=await prisma.riskFact.findUniqueOrThrow({where:{id:factId},include:{evidences:true}});
    ruleId=fact.ruleId;
    expect(fact).toMatchObject({source:"external",severity:"low",occurrenceCount:1,status:"observing",evidences:[{httpStatus:0,maskedResponseSnippet:null}]});
    expect((await POST(req("POST",{...input,event_id:randomUUID()}))).status).toBe(200);
    const other=await prisma.externalAlert.findFirstOrThrow({where:{ruleKey:rule_id,status:"pending"}});
    expect(await(await cmd({...link,id:other.id})).json()).toMatchObject({factId});
    expect(await prisma.riskFact.findUnique({where:{id:factId}})).toMatchObject({occurrenceCount:2});
    const ctx={params:Promise.resolve({id:factId})};
    expect((await pdf(req("POST"),ctx)).status).toBe(409);
    const saved=await confirm(req("PATCH",{status:"confirmed",verification:{step:"confirm",method:"owner",summary:"业务负责人已核实",evidenceId:fact.evidences[0].id}}),ctx);
    expect(saved.status).toBe(200);
    expect((await pdf(req("POST"),ctx)).status).toBe(200);
  }finally{
    const alerts=await prisma.externalAlert.findMany({where:{ruleKey:rule_id}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[...alerts.map(a=>a.id),factId,provider]}}});
    await prisma.externalAlert.deleteMany({where:{ruleKey:rule_id}});
    await prisma.asset.delete({where:{id:asset.id}});
    if(ruleId)await prisma.riskRule.delete({where:{id:ruleId}});
    await prisma.alertFeed.deleteMany({where:{provider}});
  }
},20000);
