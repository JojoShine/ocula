import { randomUUID } from "node:crypto";
import { it,expect } from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import prisma from "@/lib/prisma";
import { visitBuckets } from "@/lib/business-traffic";
import { GET as scope } from "../scope/route";
import { GET as network } from "../../network/route";
import { GET as health } from "../../businesses/route";
import {GET} from "./route";
import {GET as behavior} from "../../behavior/route";
import {GET as assets} from "../../assets/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("ranks server errors independently from volume and keeps evidence scoped to the original visit",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const at=Date.now()-2*86400000;
  const read=(q="")=>GET(new Request("http://localhost/?at="+at+"&minutes=5"+q,{headers:{cookie}}));
  expect((await GET(new Request("http://localhost/"))).status).toBe(401);
  expect((await read("&status=400")).status).toBe(400);
  const uid=randomUUID();
  await prisma.agentNode.create({data:{id:uid,name:uid,tokenPrefix:"test",tokenHash:randomUUID(),mode:"unified",samplePackets:true,
    logCollection:[{host:"192.0.2.87",path:"/access.log"},{host:uid+".test:80",path:"/host.log"}],
    statsJson:{modules:{ports:"80",iface:"eth0",networkState:"running",captured:0,
      applied:{host:false,network:true,logs:true,discovery:false}}}}});
  const domain=await prisma.asset.create({data:{host:uid+".test"}});
  const ip=await prisma.asset.create({data:{host:"192.0.2.87"}});
  const system=await prisma.businessSystem.create({data:{name:uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[{path:"/shop"}]}});
  const add=(assetId:string,normalizedPath:string,resourceKind="api")=>prisma.apiEndpoint.create({data:{
    assetId,normalizedPath,method:"GET",observedPort:assetId===ip.id?0:80,resourceKind}});
  const hit=(endpointId:string,httpStatus:number,age:number,log=false,agentId=uid)=>({id:randomUUID(),agentId,endpointId,
    fingerprint:randomUUID(),observedBy:[log?"log:access":"network"],bytes:log?288:276,occurredAt:new Date(at-age),httpStatus,
    hashes:[],resumed:false,anonymous:false,incomplete:false,sensitive:0,alerts:[]});
  try{
    const wire=await add(domain.id,"/shop/a"),log=await add(ip.id,"/shop/a"),other=await add(domain.id,"/else"),img=await add(domain.id,"/img.png","static");
    const failure=hit(wire.id,502,2000);
    await prisma.apiVisit.createMany({data:[hit(wire.id,500,1000),hit(log.id,500,1000,true),failure,
      hit(wire.id,200,2400),hit(other.id,504,0),hit(img.id,503,1200),hit(other.id,500,300000),hit(other.id,500,-1),
      hit(log.id,502,2000,true,randomUUID())]});
    const packet=await prisma.endpointSample.create({data:{id:"sample_"+randomUUID(),endpointId:wire.id,agentId:uid,
      visitId:failure.id,occurredAt:failure.occurredAt,httpStatus:502,authType:"none",expiresAt:new Date(Date.now()+60000),ciphertext:"fixture"}});
    const node=await (await read("&agent="+uid)).json();
    expect(node.codes).toEqual([[500,2],[502,1]]);
    const scopedVisits=await (await read("&agent="+uid+"&endpoint="+wire.id+"&status=502")).json();
    expect(scopedVisits.rows[0].packet.id).toBe(packet.id);
    expect(scopedVisits.rows[0].packet).not.toHaveProperty("ciphertext");
    const all=await (await read()).json();
    expect(all.totals).toEqual({api:4,assigned:3,static:1,unassigned:1});
    expect(all.possible).toBe(1);
    const estimate=await (await read("&sort=estimated&view=raw")).json();
    expect(estimate.items[0]).toMatchObject({id:wire.id,estimated:2});
    expect(estimate.items.find((e:{id:string})=>e.id===log.id)).toMatchObject({failures:2,estimated:1});
    expect(all.codes).toEqual([[500,1],[502,2],[504,1]]);
    expect((await (await read("&status=502")).json()).possible).toBe(0);
    const scoped=await (await read("&business="+system.id+"&sort=rate")).json();
    expect(scoped.items[0]).toMatchObject({id:log.id,failures:1,known:1});
    expect((await (await read("&sort=last")).json()).items[0].id).toBe(other.id);
    expect((await (await read("&endpoint="+log.id+"&status=500")).json()).total).toBe(0);
    const rawLog=await (await read("&endpoint="+log.id+"&status=500&view=raw")).json();
    expect(rawLog.rows[0]).toMatchObject({folded:true,log:true,network:false});
    const bucket=await visitBuckets(prisma,at,1);
    expect(bucket.find(b=>b.endpointId===log.id)).toMatchObject({failures:1,known:1,requests:1});
    const visits=await (await read("&status=500&endpoint="+wire.id)).json();
    expect(visits.total).toBe(1);
    expect(visits.rows[0]).toMatchObject({network:true,log:false,httpStatus:500,packet:null});
    expect(visits.rows[0]).not.toHaveProperty("fingerprint");
    const icon=await add(domain.id,"/icons/{id}/ab1234567890abcdef1234.png","static");
    const hidden=await add(ip.id,"/icons/{id}/{redacted}");
    const fixed=Math.floor(at/1000)*1000-60000;
    await prisma.apiVisit.createMany({data:[hit(icon.id,502,at-fixed-1250),hit(hidden.id,502,at-fixed,true),
      hit(hidden.id,502,at-fixed,true)]});
    const images=await (await read("&status=502&group=static")).json();
    expect(images.items[0]).toMatchObject({id:icon.id,paired:1,failures:1});
    const partial=await (await read("&status=502&group=unassigned")).json();
    expect(partial.items[0]).toMatchObject({id:hidden.id,folded:1,failures:1});
    const recent=await (await read("&minutes=1&at="+fixed+"&status=502&group=unassigned")).json();
    expect(recent.failures).toBe(1);
    const now=Math.floor(Date.now()/1000)*1000-20000;
    const submit=Array.from({length:43},(_,i)=>now+Math.floor(i/4)*1000+(i%4)*200);
    await prisma.apiVisit.createMany({data:submit.flatMap(ms=>[
      hit(wire.id,500,at-ms),hit(log.id,500,at-Math.floor(ms/1000)*1000,true),
    ])});
    const request=(query:string)=>new Request("http://localhost/?"+query,{headers:{cookie}});
    const probe=await add(domain.id,"/shop/api/healthz");
    await prisma.apiVisit.createMany({data:[
      hit(probe.id,503,at-now),
      {...hit(wire.id,500,at-now),trafficClass:"health",actor:"probe"},
    ]});
    const live=await (await health(request("health=1&view=list&q="+uid))).json();
    const systemRow=live.systems.find((s:{id:string})=>s.id===system.id);
    expect(systemRow.apis).toBe(2);
    expect((await (await assets(request("search="+uid))).json()).assets).toMatchObject([
      {endpointsCount:2,resourceCounts:{health:1}}]);
    expect(systemRow.current).toMatchObject({requests:43,known:43,failures:43});
    const history=await (await scope(request("hours=1&business="+system.id))).json();
    expect(history.apiCount).toBe(2);
    expect(history.total).toMatchObject({requests:43,known:43,failures:43,bytes:43*276});
    const chart=await (await network(request("hours=1&agentId="+uid))).json();
    expect(chart.points.reduce((n:number,p:{server:number})=>n+p.server,0)).toBe(43);
    const query="at="+chart.end+"&minutes=60&agent="+uid;
    expect(await (await GET(request(query))).json()).toMatchObject({failures:43,possible:43,total:1});
    expect(await (await GET(request(query+"&view=raw"))).json()).toMatchObject({failures:86,possible:43,total:2});
    expect(await (await GET(request(query+"&endpoint="+wire.id+"&page=6"))).json()).toMatchObject({total:43,page:6,totalPages:6});
    const api="view=resources&kind=api&assetId="+domain.id;
    const paths=async(q:string)=>(await (await assets(request(api+q))).json()).rows.map((r:{normalizedPath:string})=>r.normalizedPath);
    expect((await paths("")).sort()).toEqual(["/else","/shop/a"]);
    expect(await paths("&usage=health&packet=")).toEqual(["/shop/api/healthz"]);
    const list=async(q:string)=>(await (await behavior(request("days=1&q="+uid+q))).json()).endpoints;
    expect(await list("")).toMatchObject([{requests:43}]);
    expect(await list("&usage=health")).toHaveLength(2);
    const detail=async(q:string)=>(await (await behavior(request("endpointId="+wire.id+q))).json());
    expect(await detail("")).toMatchObject({requests:43,actors:[],nodes:[{requests:43}]});
    expect(await detail("&usage=health")).toMatchObject({requests:1,actors:[{name:"probe"}],nodes:[{requests:1}]});
    await prisma.asset.update({where:{id:domain.id},data:{inventoryExcluded:true}});
    expect((await (await read("&endpoint="+wire.id)).json()).total).toBe(0);
  }finally{
    await prisma.asset.deleteMany({where:{id:{in:[domain.id,ip.id]}}});
    await prisma.businessSystem.delete({where:{id:system.id}});
    await prisma.agentNode.delete({where:{id:uid}});
  }
});
