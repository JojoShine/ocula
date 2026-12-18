import {randomUUID} from "node:crypto";
import {it,expect} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {day} from "@/lib/baseline-rules";
import prisma from "@/lib/prisma";
import {GET,POST} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("binds verified sessions by time and issuer, isolates credentials, signals and permissions",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const uid=randomUUID();
  const agentId=(await prisma.agentNode.create({data:{name:"采集端",mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:"portal.test"}});
  const endpoint=async(name:string)=>{
    const b=await prisma.businessSystem.create({data:{name,unit:"",owner:"",environment:"test",importance:"normal",rules:[]}});
    return prisma.apiEndpoint.create({data:{assetId:asset.id,businessId:b.id,method:"GET",normalizedPath:"/api/"+name}});
  };
  const ep=await endpoint("orders"),other=await endpoint("files");
  const now=Date.now(),actor=(i:number)=>"act_"+String(i).padStart(20,"0");
  const visit=(i:number,ms:number)=>({agentId,endpointId:ep.id,actor:actor(i),fingerprint:uid,identitySeen:true,httpStatus:200,
    sourceBasis:"peer",ip:"192.0.2.1",clientType:"browser",uaSeen:true,bytes:100,sensitive:2,hashes:[],incomplete:false,
    anonymous:false,resumed:false,alerts:[],id:randomUUID(),occurredAt:new Date(ms)});
  await prisma.apiVisit.createMany({data:[...Array.from({length:12},(_,j)=>visit(1,now-(2+j%3)*day-j-12*3600000)),
    visit(1,now-4000),visit(3,now-3000),{...visit(2,now-2000),clientType:"app",ip:"192.0.2.2",endpointId:other.id},
    {...visit(1,now-1000),identitySeen:false},visit(4,now-100),visit(1,now-7*day)]});
  const url="http://localhost/api/v1/identities?assetId="+asset.id;
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const read=async(view="all")=>(await GET(new Request(url+"&view="+view,{headers:{cookie}}))).json();
  const post=(data:object,token?:string,link=url)=>POST(new Request(link,{method:"POST",body:JSON.stringify(data),
    headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})}}));
  expect((await GET(new Request(url))).status).toBe(401);
  expect((await read()).summary).toMatchObject({accounts:0,unidentified:1});
  const {sourceId}=await (await post({action:"create",kind:"sso",issuer:"统一认证"})).json();
  const {token}=await (await post({action:"rotate",sourceId})).json();
  expect(token).toBeTruthy();
  const row=(i:number)=>({subject:i===3?"B":"A",evidence:"proof-"+i,agentId,actor:actor(i),organization:"测试单位",
    startsAt:new Date(now-6*day).toISOString(),expiresAt:new Date(now+day).toISOString()});
  const batch={action:"bind",sourceId,records:[{...row(1),allowed:[ep.businessId]},{...row(2),denied:[other.businessId]},row(3)]};
  expect((await post(batch,token,url+"x")).status).toBe(401);
  expect((await post({...batch,records:[{...row(1),token:"bad"}]},token)).status).toBe(400);
  expect((await post({action:"rotate",sourceId},token)).status).toBe(401);
  expect(await (await post(batch,token)).json()).toMatchObject({added:3});
  expect(await (await post(batch,token)).json()).toMatchObject({duplicates:3});
  expect((await post({...batch,records:[row(4),{...row(1),evidence:"another"}]})).status).toBe(409);
  expect((await read("history")).total).toBe(3);
  const result=await read("known");
  expect(JSON.stringify(result)).not.toContain(token);
  expect(result.summary).toMatchObject({accounts:2,attention:1,known:15});
  expect(result.rows[0]).toMatchObject({count:14,sessions:2,sensitive:28,days:3});
  expect(result.rows[0].signals).toHaveLength(5);
  expect(result.rows[0].scope).toMatchObject([{permission:"明确禁止"},{permission:"已授权"}]);
  expect(result.rows[1].scope[0].permission).toBe("权限未知");
  const second=await (await post({action:"create",kind:"business",issuer:"业务账号"})).json();
  expect((await post({...batch,sourceId:second.sourceId,records:[row(4)]})).status).toBe(200);
  expect((await read()).summary.accounts).toBe(3);
  expect((await post({action:"revoke",sourceId,evidence:"proof-2"},token)).status).toBe(200);
  const remaining=await read("attention");
  expect(remaining.rows[0].signals.map((s:{reason:string})=>s.reason)).toEqual(["偏离常用时段超过 1 小时"]);
  expect(remaining.rows[0].sessions).toBe(1);
  expect((await post(batch,token)).status).toBe(409);
  await post({action:"disable",sourceId});
  expect((await post(batch,token)).status).toBe(401);
  expect(await prisma.auditLog.count({where:{targetId:asset.id,targetType:"identity"}})).toBe(7);
});
