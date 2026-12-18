import { randomUUID } from "node:crypto";
import { it,expect } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("filters a full window and keeps original marks and overlapping outgoing evidence",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");
  expect(db.pathname).toBe("/unified");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const agent=await prisma.agentNode.create({data:{name:"0-test",tokenPrefix:"test",tokenHash:randomUUID(),mode:"unified",flowDNS:true,flowProcess:true}});
  const agentId=agent.id,batchId=randomUUID().replaceAll("-",""),now=Date.now();
  const rows=Array.from({length:65},(_,i)=>({
    local:"10.0.0.2",remote:i===63?"10.0.0.5":"192.0.2.3",localPort:4000+i,remotePort:443,protocol:"TCP",
    tx:i,rx:200-2*i,direction:i===0?"in":"out",first:now-3000+i*10,last:now-2900+i*10,since:now-3000+i*10,
    ...(i===63?{process:"Worker",domain:"internal.example.test"}:{}),
  }));
  const start=new Date(now-60000),at=new Date(now);
  await prisma.flowWindow.create({data:{agentId,batchId,start,at,rows,tx:2080,rx:8840,omitted:0,skipped:0}});
  const business=await prisma.businessSystem.create({data:{name:"test-"+randomUUID(),owner:"",unit:"",environment:"test",importance:"normal",rules:[]}});
  await prisma.trafficMark.create({data:{agentId,startsAt:start,spec:{scope:"session",values:[batchId+":63"],businessId:business.id,
    name:"fixture",trust:"watch",note:"test",zone:"auto",tags:[]}}});
  await prisma.observationRisk.create({data:{key:randomUUID(),agentId,kind:"egress",status:"confirmed",
    subject:"TCP / 192.0.2.3 / 443",firstAt:new Date(now-3000),lastAt:new Date(now-2980),codes:["new"],evidence:{}}});
  const get=(query:string)=>GET(new Request("http://localhost/api/v1/network/sessions?annotate=1&agentId="+agentId+
    "&hours=1&index=0&end="+now+"&"+query,{headers:{cookie}}));
  expect((await get("sort=invalid")).status).toBe(400);
  const host=randomUUID()+".test";
  await prisma.asset.create({data:{host,apiRouteMap:{create:{entries:["https:443"],nodes:[{agentId,port:4000}],revision:randomUUID()}}}});
  const incoming=(await (await get("zone=inbound")).json()).window;
  expect(incoming).toMatchObject({total:1,listeners:{"4000":host},rows:[{session:batchId+":0",direction:"in",self:false}]});
  expect(incoming.profiles["192.0.2.3"].location).toBe("归属地未知");
  expect(incoming.rows[0].publicIp).toBeUndefined();
  const outgoing=(await (await get("zone=outbound")).json()).window;
  expect(outgoing.total).toBe(63);
  expect(outgoing.listeners).toEqual({});
  const ranked=(await (await get("sort=risk")).json()).window;
  expect(ranked.rows).toHaveLength(50);
  expect(ranked.rows.slice(0,4).map((r:{tx:number})=>r.tx)).toEqual([1,2,63,0]);
  expect(ranked.rows[3].risk).toBeUndefined();
  const selected=(await (await get("zone=internal&domain=EXAMPLE&process=worker&businessId="+business.id)).json()).window;
  expect(selected).toMatchObject({total:1,unfiltered:65,rows:[{session:batchId+":63",risk:"watch",business:business.name}]});
  const second=(await (await get("sort=tx&page=2")).json()).window;
  expect(second.rows[0].session).toBe(batchId+":14");
});
