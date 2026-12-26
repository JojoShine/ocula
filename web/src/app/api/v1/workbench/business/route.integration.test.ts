import {randomUUID} from "node:crypto";
import {it,expect} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import prisma from "@/lib/prisma";
import {GET as health} from "../../businesses/route";
import {GET} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("matches business risk and ranking counts, scopes visit evidence and paginates",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const uid=randomUUID(),host=uid+".test";
  const asset=await prisma.asset.create({data:{host}});
  const rule=await prisma.riskRule.create({data:{code:uid,name:uid,severity:"high",description:"",remediation:"",category:"test"}});
  const business=await prisma.businessSystem.create({data:{name:uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[{host,path:"/app"}]}});
  const request=(q:string)=>new Request("http://localhost/?"+q,{headers:{cookie}});
  const at=Date.now()-5000;
  const read=async(view:string)=> (await GET(request("business="+business.id+"&at="+at+"&view="+view))).json();
  try{
    expect((await GET(new Request("http://localhost/"))).status).toBe(401);
    const add=(normalizedPath:string)=>prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath,method:"GET",observedPort:80}});
    const api=await add("/app/list"),other=await add("/outside"),probe=await add("/app/healthz");
    for(const [ep,status] of [[api,"open"],[other,"open"],[api,"accepted"]] as const){
      const endpoint=status==="accepted"?await add("/app/old"):ep;
      await prisma.riskFact.create({data:{assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,status,title:"fixture",severity:"high",
        evidences:{create:{occurredAt:new Date(at),authType:"none",httpStatus:200,matchedCount:1}}}});
    }
    const hit=(endpointId:string,age:number,httpStatus:number|null=200)=>({id:randomUUID(),agentId:uid,endpointId,
      fingerprint:randomUUID(),observedBy:["network"],bytes:100,occurredAt:new Date(at-age),httpStatus,
      hashes:[],resumed:false,anonymous:false,incomplete:false,sensitive:0,alerts:[]});
    await prisma.apiVisit.createMany({data:[...Array.from({length:9},(_,i)=>hit(api.id,1000+i)),hit(api.id,0,502),
      hit(api.id,2000,null),hit(other.id,100),hit(probe.id,200,500),{...hit(api.id,300),trafficClass:"health"},
      hit(api.id,310000),hit(api.id,-60000)]});
    const home=await (await health(request("health=1&view=list&q="+uid))).json();
    expect(home.systems[0]).toMatchObject({risks:1,current:{requests:11,failures:1}});
    expect(await read("risks")).toMatchObject({total:1,rows:[{title:"fixture",endpoint:{id:api.id}}]});
    const visits=await read("requests");
    expect(visits).toMatchObject({total:11,totalPages:2});
    expect(visits.rows[0]).not.toHaveProperty("fingerprint");
    expect(await read("requests&page=2")).toMatchObject({total:11,rows:[{httpStatus:null}]});
    expect(await read("failures")).toMatchObject({total:1,rows:[{httpStatus:502,packet:null,endpoint:{id:api.id}}]});
    await prisma.asset.update({where:{id:asset.id},data:{inventoryExcluded:true}});
    expect((await read("requests")).total).toBe(0);
    expect((await read("risks")).total).toBe(0);
  }finally{
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.riskRule.delete({where:{id:rule.id}});
    await prisma.businessSystem.delete({where:{id:business.id}});
  }
});
