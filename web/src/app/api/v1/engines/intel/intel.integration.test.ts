import {it,expect,vi} from "vitest";
import {createHash,randomUUID} from "node:crypto";
import prisma from "@/lib/prisma";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {correlate,requestLinks,matchLinks,matchFiles} from "@/lib/intel-match";
import {sync} from "@/lib/intel-sync";
import {GET,POST} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("imports atomically, retains last good feed, rolls back and only flags exact matches",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const actor=getAdminCredentials().username,agentId=randomUUID(),at=new Date();
  const base="http://localhost/api/v1/engines/intel";
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(actor),"content-type":"application/json"};
  const post=(body:object)=>POST(new Request(base,{method:"POST",headers,body:JSON.stringify(body)}));
  const pack=(id:string,kind:string,value:string)=>{
    const text=JSON.stringify({source:id,indicators:[{kind,value,label:"test"}]});
    return {action:"import",id,text,sha256:createHash("sha256").update(text).digest("hex")};
  };
  expect((await GET(new Request(base))).status).toBe(401);
  expect((await POST(new Request(base,{method:"POST"}))).status).toBe(401);
  expect(await prisma.intelSource.count()).toBe(0);
  try{
    await prisma.agentNode.create({data:{id:agentId,name:agentId,mode:"unified",tokenHash:agentId,tokenPrefix:"test",
      collectionPolicy:{host:true,security:true,network:true,discovery:false,logs:false}}});
    const sha256="a".repeat(64);
    const a=pack("bazaar","sha256",sha256);
    expect((await post(a)).status).toBe(200);
    expect((await post({...a,text:"bad"})).status).toBe(409);
    expect((await post(pack("bazaar","sha256","b".repeat(64)))).status).toBe(200);
    expect((await post({action:"rollback",id:"bazaar"})).status).toBe(200);
    expect((await post(pack("threatfox","endpoint","192.0.2.5:443"))).status).toBe(200);
    await prisma.intelScan.create({data:{agentId,at,sample:{at:+at,scanned:1,skipped:0,errors:0,yara:false,files:[{name:"test",sha256}]}}});
    for(const port of [80,443])await prisma.egressSample.create({data:{agentId,batchId:"s"+port,subject:"s",remote:"192.0.2.5",port,
      protocol:"TCP",at,first:at,since:at,tx:1n,rx:2n,localPort:50000,groups:1}});
    await correlate();await correlate();
    const findings=await prisma.observationRisk.findMany({where:{agentId}});
    expect(findings.map(f=>f.kind).sort()).toEqual(["intel","malware"]);
    expect(JSON.stringify(findings)).toContain(sha256);
    expect(JSON.stringify(findings)).not.toContain("192.0.2.5:80");
    const ip="8.8.4.4",host=agentId+".example";
    const asset=await prisma.asset.create({data:{id:agentId,host}});
    const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath:"/test",method:"GET"}});
    const visits=new Map<string,Map<string,string>>();
    for(const [sourceBasis,trafficClass] of [["peer","business"],["unknown","business"],["peer","health"]]){
      const id=randomUUID();
      await prisma.apiVisit.create({data:{id,agentId,endpointId:ep.id,occurredAt:at,fingerprint:id,ip,peerIp:ip,sourceBasis,
        trafficClass,bytes:0,sensitive:0,hashes:[],incomplete:false,anonymous:true,resumed:false,alerts:[]}});
      if(sourceBasis==="peer")visits.set(id,requestLinks({queryString:"next=https://bad.example/test?token=secret"}));
    }
    const hash=[...visits.values()][0].keys().next().value!;
    await prisma.intelSource.create({data:{id:"urlhaus",version:"test",count:2}});
    await prisma.intelIndicator.createMany({data:[{kind:"urlset",value:hash.slice(0,3),label:hash},{kind:"domain",value:"bad.example",label:"host"}]
      .map(i=>({...i,feed:"urlhaus",version:"test",seen:at}))});
    expect((await post(pack("threatfox","endpoint",ip+":443"))).status).toBe(200);
    for(let i=0;i<2;i++){
      await matchLinks(agentId,visits);
      await matchFiles({id:agentId,name:agentId},"landed",[{name:"file",sha256}],at);
      await correlate();
    }
    const extra=await prisma.observationRisk.findMany({where:{agentId,kind:{in:["inbound","url","landed"]}}});
    expect(extra.map(e=>e.kind).sort()).toEqual(["inbound","landed","url"]);
    expect(JSON.stringify(extra)).toContain("完整链接");
    expect(JSON.stringify(extra)).not.toContain("secret");
    expect(extra.find(e=>e.kind==="inbound")?.evidence).toMatchObject({origin:{ip,basis:"peer",host}});
    const fetch=vi.fn();vi.stubGlobal("fetch",fetch);
    expect(await sync("suricata",actor)).toMatch(/停用/);
    expect(fetch).not.toHaveBeenCalled();
    const state=await (await GET(new Request(base,{headers}))).json();
    expect(state.sources.find((s:{id:string})=>s.id==="bazaar")).toMatchObject({count:1,enabled:false});
    expect(JSON.stringify(state)).not.toContain(sha256);
  }finally{
    vi.unstubAllGlobals();
    await prisma.observationRisk.deleteMany({where:{agentId}});
    await prisma.egressSample.deleteMany({where:{agentId}});
    await prisma.intelScan.deleteMany({where:{agentId}});
    await prisma.asset.deleteMany({where:{id:agentId}});
    await prisma.agentNode.deleteMany({where:{id:agentId}});
    await prisma.intelIndicator.deleteMany({where:{feed:{in:["bazaar","threatfox","urlhaus"]}}});
    await prisma.intelSource.deleteMany({where:{id:{in:["bazaar","threatfox","urlhaus"]}}});
    await prisma.auditLog.deleteMany({where:{targetType:"intel",createdAt:{gte:at}}});
  }
});
