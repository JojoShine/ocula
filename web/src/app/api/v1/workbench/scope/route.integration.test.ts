import { randomUUID } from "node:crypto";
import { it,expect } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("scopes the two dashboard views to the same business and period",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const read=(query:string)=>GET(new Request("http://localhost/?"+query,{headers:{cookie}}));
  expect((await GET(new Request("http://localhost/"))).status).toBe(401);
  expect((await read("hours=0")).status).toBe(400);
  expect((await read("hours=1&business=missing")).status).toBe(404);
  const uid=randomUUID();
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const system=await prisma.businessSystem.create({data:{name:uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[]}});
  try{
    expect(Object.keys(await (await read("")).json())).toEqual(["businesses"]);
    for(const linked of [true,false]){
      const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,businessId:linked?system.id:null,method:"GET",normalizedPath:linked?"/a":"/b"}});
      await prisma.apiVisit.createMany({data:[10000,7200000].map(age=>({agentId:uid,endpointId:ep.id,fingerprint:uid,httpStatus:503,
        bytes:100,sensitive:1,hashes:[],incomplete:false,anonymous:false,resumed:false,alerts:[],id:randomUUID(),occurredAt:new Date(Date.now()-age)}))});
    }
    for(const hours of [1,24]){
      const report=await (await read("business="+system.id+"&hours="+hours)).json();
      const count=hours===1?1:2;
      expect(report.total).toMatchObject({requests:count,failures:count,sensitive:count,bytes:100*count});
      expect(report.operation).toEqual(report.security);
      expect(report.operation).toHaveLength(1);
      expect(report.operation[0].path).toContain("/a");
    }
  }finally{
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.businessSystem.delete({where:{id:system.id}});
  }
});
