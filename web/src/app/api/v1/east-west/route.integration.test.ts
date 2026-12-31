import {randomUUID} from "node:crypto";
import {expect,it} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {day} from "@/lib/baseline-rules";
import type {EastWestPage} from "@/lib/east-west";
import prisma from "@/lib/prisma";
import {GET,POST} from "./route";

it.runIf(process.env.OCULA_TEST_EAST_WEST==="1")("isolates peers and serializes advisory policies without changing enforcement",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/eastwest"]);
  const id=randomUUID(),now=Date.now(),at=new Date(now-60000);
  const admin=createSessionToken(getAdminCredentials().username);
  const viewer=createSessionToken("viewer",60,now,{memberId:"viewer",revision:1});
  const request=(token:string,data?:object,query="")=>new Request("http://localhost/api/v1/east-west?"+query,{
    headers:{cookie:SESSION_COOKIE_NAME+"="+token,"content-type":"application/json"},
    method:data?"POST":"GET",body:data?JSON.stringify(data):undefined,
  });
  const sample=(remote:string,port:number,time=at)=>({agentId:id,subject:"TCP / "+remote+" / "+port,protocol:"TCP",port,
    batchId:randomUUID(),remote,at:time,since:time,first:time,groups:1,tx:12,rx:6,localPort:45678});
  const peer=sample("10.0.0.2",5432),external=sample("192.0.2.1",80),self=sample("10.0.0.1",80);
  await prisma.agentNode.create({data:{id,mode:"unified",name:id,tokenHash:randomUUID(),tokenPrefix:"test",statsJson:{host:{interfaceIp:self.remote}}}});
  try{
    await prisma.egressSample.createMany({data:[peer,self,external,sample(peer.remote,peer.port,new Date(now-day*3))]});
    expect((await GET(request(""))).status).toBe(401);
    const get=async(days:number)=>await (await GET(request(admin,undefined,"days="+days+"&q="+id))).json() as EastWestPage;
    const one=await get(1);
    expect(one.total).toBe(1);
    expect(one.rows[0]).toMatchObject({tx:12,rx:6,decision:"review",fresh:false});
    expect((await get(7)).rows[0]).toMatchObject({tx:24,rx:12});
    const payload={agentId:id,subject:peer.subject,revision:0,decision:"deny",note:"integration test"};
    expect((await POST(request(viewer,payload))).status).toBe(403);
    expect((await POST(request(admin,{...payload,subject:external.subject}))).status).toBe(409);
    expect((await POST(request(admin,{...payload,subject:self.subject}))).status).toBe(409);
    const writes=await Promise.all([POST(request(admin,payload)),POST(request(admin,payload))]);
    expect(writes.map(v=>v.status).sort()).toEqual([200,409]);
    expect((await get(1)).rows[0]).toMatchObject({decision:"deny",violated:false,revision:1});
    expect(await prisma.egressAllow.count({where:{agentId:id}})).toBe(0);
    expect(await prisma.auditLog.count({where:{action:"east_west.policy",targetId:id}})).toBe(1);
  }finally{
    await prisma.auditLog.deleteMany({where:{targetId:id}});
    await prisma.egressSample.deleteMany({where:{agentId:id}});
    await prisma.agentNode.delete({where:{id}});
  }
});
