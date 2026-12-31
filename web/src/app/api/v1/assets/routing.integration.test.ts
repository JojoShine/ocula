import { randomUUID } from "node:crypto";
import { expect,it,vi } from "vitest";
import prisma from "@/lib/prisma";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import { businessEndpoints } from "@/lib/business-traffic";
import { apiPeers } from "@/lib/api-routing";
import { findOverlap } from "@/lib/unified-overlap";
import { IngestEventSchema } from "@/lib/protocol";
import { PUT } from "./[id]/routing/route";
import { GET as inventory } from "./route";
import { GET as businesses } from "../businesses/route";
import { GET as behavior } from "../behavior/route";
import { GET as workbench } from "../workbench/route";
import { GET as overview } from "../overview/route";
import { GET as facts } from "../facts/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("groups only configured API routes before pagination and retains node evidence",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".example.test";
  const {id}=await prisma.asset.create({data:{host}});
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const url="http://localhost/api/v1/";
  const request=(s:string)=>new Request(url+s,{headers:{cookie}});
  const put=(mapping:unknown,revision:string|null=null)=>PUT(new Request(url+"assets/"+id+"/routing",{method:"PUT",headers:{cookie,"content-type":"application/json"},body:JSON.stringify({mapping,revision})}),{params:Promise.resolve({id})});
  const agents=[randomUUID(),randomUUID()];
  const code="TEST_"+randomUUID();
  const rule=await prisma.riskRule.create({data:{code,category:"test",name:code,description:"",remediation:"",severity:"medium"}});
  const ids:string[]=[];
  const clock=vi.spyOn(Date,"now").mockReturnValue(Date.now());
  try {
    await prisma.agentNode.createMany({data:agents.map(id=>({id,name:id,tokenHash:randomUUID(),tokenPrefix:"test",mode:"unified"}))});
    const now=new Date(Date.now());
    for(const port of [80,81,0,9000]){
      const e=await prisma.apiEndpoint.create({data:{assetId:id,method:"GET",normalizedPath:"/orders",observedPort:port,
        authType:port===81?"bearer":"none",hitCount:3,
        sensitiveFields:{create:{direction:"query",jsonPath:"$.query.mobile",dataType:"cn_phone",level:"L3"}},
        riskFacts:{create:{assetId:id,ruleId:rule.id,title:"test",severity:"medium",
          evidences:{create:{authType:"none",occurredAt:now,httpStatus:200}}}},
        visits:{create:{id:randomUUID(),occurredAt:now,agentId:agents[Number(port===81)],fingerprint:randomUUID(),
          sensitive:0,hashes:[],bytes:20,httpStatus:200,ip:"192.0.2.2",observedBy:["network"],anonymous:false,resumed:false,incomplete:false,alerts:[]}},
      }});
      ids.push(e.id);
    }
    const mapping={nodes:agents.map((agentId,j)=>({agentId,port:80+j})),entries:["http:80","https:443"],includeUnknown:true};
    expect((await put({...mapping,entries:["https:99999"]})).status).toBe(400);
    const response=await put(mapping);
    expect(response.status).toBe(200);
    const {mapping:current}=await response.json();
    expect((await put(null)).status).toBe(409);
    expect(await apiPeers(prisma,ids[1])).toEqual(ids.slice(0,3).sort());
    const sources=await businessEndpoints(prisma,Date.now());
    expect(sources.find(e=>e.id===ids[1])).toMatchObject({observed:[agents[1]],routed:agents});
    expect(sources.find(e=>e.id===ids[3])).toMatchObject({observed:[agents[0]],routed:null});
    // The board includes other businesses in the same database. Compare the same minute before and after assignment.
    const snapshot=async()=> (await businesses(request("businesses?health=1&view=list"))).json();
    const before=await snapshot();
    const prior=before.trend.at(-1);
    const system=await prisma.businessSystem.create({data:{name:host,unit:"",owner:"",environment:"测试",importance:"一般",rules:[{host,port:80}]}});
    try {
      const result=await(await businesses(request("businesses?health=1"))).json();
      const board=await snapshot();
      expect(board.trend).toHaveLength(60);
      expect(board.agents.total).toBeGreaterThanOrEqual(2);
      expect(board.trend.at(-1)).toMatchObject({
        requests:prior.requests+1,success:prior.success+1,bytes:prior.bytes+20,
        redirect:prior.redirect,clientErrors:prior.clientErrors,sensitive:prior.sensitive,
      });
      expect(board.traffic.requests).toBe(before.traffic.requests+1);
      expect(board.trend.slice(-5).reduce((sum:number,p:{requests:number})=>sum+p.requests,0)).toBe(board.traffic.requests);
      expect(board.systems.find((s:{id:string})=>s.id===system.id)?.current).toEqual(
        result.systems.find((s:{id:string})=>s.id===system.id).current);
      const row=result.systems.find((s:{id:string})=>s.id===system.id);
      expect(row.collectors).toEqual(expect.arrayContaining([
        expect.objectContaining({key:"agent:"+agents[0],source:"近 24 小时流量"}),
        expect.objectContaining({key:"agent:"+agents[1],source:"入口映射"}),
      ]));
      expect(row.state).toBe("监控不完整");
    } finally {
      await prisma.businessSystem.delete({where:{id:system.id}});
    }
    const assets=await (await inventory(request("assets?search="+encodeURIComponent(host)))).json();
    expect(assets.assets).toMatchObject([{id,endpointsCount:2,endpoints:[],otherResources:[]}]);
    const list=async(extra:string)=>(await inventory(request("assets?view=resources&assetId="+id+extra))).json();
    expect((await list("&pageSize=1")).pagination.total).toBe(2);
    const diff=await list("&mismatch=1");
    expect(diff.rows).toMatchObject([{authType:"mixed",hitCount:9,activeRiskFactsCount:1,sensitiveFields:[{hitCount:3}]}]);
    expect(diff.rows[0].members).toHaveLength(3);
    expect((await list("&physical=1")).pagination.total).toBe(4);
    const visits=await(await behavior(request("behavior?q="+host))).json();
    expect(visits.endpoints).toHaveLength(2);
    expect(visits.endpoints[0].requests).toBe(3);
    expect(visits.summary).toEqual({all:2,anomalies:0,sensitive:0});
    const filtered=await(await behavior(request("behavior?q="+host+"&focus=anomalies"))).json();
    expect(filtered).toEqual({endpoints:[],summary:visits.summary});
    expect(await(await behavior(request("behavior?endpointId="+ids[1]))).json()).toMatchObject({requests:3,bytes:60});
    expect((await overview(request("overview"))).status).toBe(200);
    await prisma.attackObservation.createMany({data:["blocked","attempt","impact"].map((outcome,index)=>({
      id:randomUUID(),assetId:id,ruleCode:code,method:"GET",normalizedPath:"/orders",observedPort:80,sourceKind:"test",
      occurredAt:new Date(+now-index*3600000),httpStatus:200,outcome,reason:"test",coverage:"test",
    }))});
    const brief=await(await workbench(request("workbench"))).json();
    expect(brief.attackHours).toHaveLength(24);
    expect(brief.attackHours[23].blocked).toBeGreaterThan(0);
    expect(brief.attackHours[22].attempts).toBeGreaterThan(0);
    expect(brief.attackHours[21].impacts).toBeGreaterThan(0);
    expect(brief.risks).toBeGreaterThanOrEqual(1);
    expect((await(await facts(request("facts?groupBy=interface&assetId="+id))).json()).total).toBe(2);
    const event=IngestEventSchema.parse({host,method:"GET",rawPath:"/orders",normalizedPath:"/orders",statusCode:200,
      occurredAt:now.toISOString(),responseBytes:20,sourceIp:"192.0.2.2",authType:"none"});
    const match=(agentId:string)=>findOverlap(prisma,agentId,undefined,event,"log",host,443,"GET","/orders",{port:81,hosts:[host]},id);
    expect((await match(agents[1]))?.endpointId).toBe(ids[1]);
    expect(await match(agents[0])).toBeNull();
    expect((await put(null,current.revision)).status).toBe(200);
    expect((await list("")).pagination.total).toBe(4);
  } finally {
    clock.mockRestore();
    await prisma.auditLog.deleteMany({where:{targetId:id}});
    await prisma.asset.delete({where:{id}});
    await prisma.agentNode.deleteMany({where:{id:{in:agents}}});
    await prisma.riskRule.delete({where:{id:rule.id}});
  }
},20000);
