import {it,expect,vi} from "vitest";
import {randomUUID} from "node:crypto";
import {syncIncidents} from "@/lib/incident-scheduler";
import {ACTIONABLE_FACT_WHERE} from "@/lib/fact-eligibility";
import {GET as incident} from "../incidents/route";
import {GET as engines} from "../engines/route";
import {GET as dashboard} from "../workbench/route";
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
    expect(fact).toMatchObject({source:"external",severity:"critical",occurrenceCount:1,status:"open",evidences:[{httpStatus:0,maskedResponseSnippet:null}]});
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

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("unifies local, exact and ambiguous external findings without inventing endpoints or confirming impact",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const uid=randomUUID(),host=uid+".test";
  const url="http://localhost/api/v1/external-alerts?provider=sigma";
  const push=(rows:object[])=>POST(new Request(url,{method:"POST",headers,body:JSON.stringify(rows)}));
  const queue=async(key="")=>(await GET(new Request(url+"&queue="+key,{headers}))).json();
  const board=async()=>(await dashboard(new Request("http://localhost/",{headers}))).json();
  const asset=await prisma.asset.create({data:{host}});
  const endpoint=await prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath:"/orders",method:"GET",observedPort:80}});
  await prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath:"/orders",method:"GET",observedPort:443}});
  const rule=await prisma.riskRule.create({data:{code:uid,name:"local",category:"test",severity:"medium",description:"",remediation:""}});
  const facts={assetId:asset.id};
  const target={rule_id:uid,method:"GET",host,path:"/orders",timestamp:new Date().toISOString(),level:"high"};
  const active={businessName:"待归属 · "+host};
  try{
    const before=await board();
    const inventory=async()=>(await engines(new Request("http://localhost/",{headers}))).json();
    const prev=await inventory();
    const local=await prisma.riskFact.create({data:{...facts,endpointId:endpoint.id,ruleId:rule.id,title:"local",severity:"medium",
      firstSeenAt:new Date(),lastSeenAt:new Date(),evidences:{create:{occurredAt:new Date(),authType:"unknown",httpStatus:200,matchedCount:1}}}});
    const hit={...target,event_id:"hit",port:80};
    expect(await(await push([hit,hit,{...hit,event_id:"again",level:"low"},target,{...target,event_id:"ambiguous"},{...target,path:undefined,method:undefined}])).json())
      .toMatchObject({added:5,duplicates:1});
    await syncIncidents();
    await syncIncidents();
    const linked=await prisma.riskFact.findFirstOrThrow({where:{...facts,source:"external"},include:{evidences:true}});
    expect(linked).toMatchObject({status:"open",severity:"high",occurrenceCount:2,endpointId:endpoint.id});
    expect(linked.evidences).toHaveLength(2);
    expect(await prisma.riskFact.count({where:{...facts,...ACTIONABLE_FACT_WHERE}})).toBe(2);
    const groups=(await queue()).rows.filter((r:{host:string})=>r.host===host);
    expect(groups).toHaveLength(2);
    const ambiguous=groups.find((r:{hits:number})=>r.hits===2);
    expect(ambiguous.matches).toBe(2);
    expect((await queue(ambiguous.key)).rows).toHaveLength(2);
    const stats=await inventory();
    expect(stats.hitRules.sigma).toBe((prev.hitRules.sigma??0)+1);
    expect(stats.alerts.sigma).toBe((prev.alerts.sigma??0)+5);
    const after=await board();
    expect(after.pendingExternal-before.pendingExternal).toBe(2);
    expect(after.risks-before.risks).toBe(4);
    const cases=await prisma.incident.findMany({where:active,include:{signals:true}});
    expect(cases).toHaveLength(1);
    expect(cases[0].signals.map(s=>s.sourceId)).toEqual(expect.arrayContaining([local.id,linked.id,ambiguous.key]));
    expect(cases[0].signals).toHaveLength(4);
    expect(await prisma.apiEndpoint.count({where:facts})).toBe(2);
    const records=(await queue(ambiguous.key)).rows;
    expect((await PATCH(new Request(url,{method:"PATCH",headers,body:JSON.stringify({action:"dismiss",id:records[0].id})}))).status).toBe(200);
    expect((await prisma.incidentSignal.findFirstOrThrow({where:{sourceId:ambiguous.key}})).detail).toContain("1 条告警");
    await syncIncidents();
    await prisma.riskFact.update({where:{id:linked.id},data:{status:"accepted"}});
    await push([{...hit,event_id:"third"}]);
    await syncIncidents();
    expect(await prisma.riskFact.findUnique({where:{id:linked.id}})).toMatchObject({status:"accepted",occurrenceCount:2});
    expect(await prisma.externalAlert.count({where:{ruleKey:uid,status:"linked"}})).toBe(2);
    expect((await queue()).rows.filter((r:{host:string})=>r.host===host)).toHaveLength(2);
    expect(await prisma.incidentSignal.count({where:{incident:active,endedAt:null}})).toBe(3);
    const detailUrl="http://localhost/api/v1/incidents?id="+cases[0].id;
    expect((await incident(new Request(detailUrl,{headers}))).status).toBe(200);
    await prisma.businessSystem.create({data:{id:uid,name:uid,owner:"",unit:"",environment:"test",importance:"一般",rules:[{host}]}});
    const member=await prisma.incidentMember.create({data:{username:uid,passwordHash:"unused",role:"security",businessIds:[uid]}});
    const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(uid,3600,Date.now(),{memberId:member.id,revision:0});
    expect((await incident(new Request(detailUrl,{headers:{cookie}}))).status).toBe(404);
    await push([{...hit,rule_id:uid+"-new",event_id:"new"}]);
    await syncIncidents();
    const assigned=await prisma.incident.findFirstOrThrow({where:{businessId:uid},include:{signals:true}});
    expect(assigned.signals).toHaveLength(2);
    expect(assigned.signals.some(s=>s.sourceId===local.id)).toBe(true);
    expect(assigned.signals.some(s=>s.detail.includes("第三方告警"))).toBe(true);
  }finally{
    const alerts=await prisma.externalAlert.findMany({where:{host}});
    const rules=await prisma.riskFact.findMany({where:facts,select:{ruleId:true}});
    await prisma.incident.deleteMany({where:{OR:[active,{businessId:uid}]}});
    await prisma.incidentMember.deleteMany({where:{username:uid}});
    await prisma.businessSystem.deleteMany({where:{id:uid}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[...alerts.map(a=>a.id),"sigma"]}}});
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.riskRule.deleteMany({where:{id:{in:[rule.id,...rules.map(r=>r.ruleId)]}}});
  }
},20000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("matches a unique recorded visit across ports but never guesses on a tie",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",path="/test",method="POST";
  const asset=await prisma.asset.create({data:{host,endpoints:{create:[80,81].map(observedPort=>({observedPort,normalizedPath:path,method}))}},
    include:{endpoints:{orderBy:{observedPort:"asc"}}}});
  const [a,b]=asset.endpoints;
  const times=[0,1,2].map(i=>new Date(Date.now()-3000+i));
  const rows=times.map((observedAt,i)=>({provider:"crs",ruleKey:"941310",id:uid+i,level:"critical",
    observedAt,httpStatus:200,host,method,path,matchContext:"请求参数 · title"}));
  const visit=(endpointId:string,i:number)=>({id:randomUUID(),agentId:uid,endpointId,occurredAt:times[i],httpStatus:200,
    fingerprint:randomUUID(),observedBy:["network"],bytes:50,sensitive:0,hashes:[],resumed:false,anonymous:false,incomplete:false,alerts:[]});
  const first=visit(a.id,0);
  try{
    await prisma.apiVisit.createMany({data:[first,visit(a.id,1),visit(b.id,1),{...visit(a.id,2),httpStatus:404}]});
    await prisma.externalAlert.createMany({data:rows});
    await syncIncidents();
    await syncIncidents();
    const fact=await prisma.riskFact.findFirstOrThrow({where:{assetId:asset.id},include:{evidences:true}});
    expect(fact).toMatchObject({endpointId:a.id,status:"open",severity:"medium",occurrenceCount:1,evidences:[{visitId:first.id}]});
    expect(fact.title).toContain("XSS");
    expect(JSON.stringify(fact.evidences)).toContain("请求参数 · title");
    expect(await prisma.externalAlert.count({where:{host,status:"pending"}})).toBe(2);
  }finally{
    await prisma.incident.deleteMany({where:{businessName:"待归属 · "+host}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:rows.map(r=>r.id)}}});
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("shows CrowdSec sources only for proven visits on the target, respecting retention",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",occurredAt=new Date();
  const asset=await prisma.asset.create({data:{host,endpoints:{create:{method:"GET",normalizedPath:"/test"}}},include:{endpoints:true}});
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const url="http://localhost/api/v1/external-alerts?provider=crowdsec";
  const visit=(ip:string,sourceBasis:string)=>({id:randomUUID(),agentId:uid,endpointId:asset.endpoints[0].id,occurredAt,httpStatus:404,
    fingerprint:randomUUID(),observedBy:["network"],bytes:50,sensitive:0,hashes:[],resumed:false,anonymous:false,incomplete:false,alerts:[],ip,sourceBasis});
  const visits=[visit("192.0.2.1","peer"),visit("192.0.2.2","proxy"),visit("192.0.2.3","unknown")];
  const get=async(q:string)=>(await GET(new Request(url+q,{headers}))).json();
  try{
    await prisma.apiVisit.createMany({data:visits});
    const events=[...visits.map(v=>v.id),randomUUID()].map(id=>({id,scenario:"crowdsecurity/http-probing",
      start_at:occurredAt.toISOString(),events:[{meta:[{key:"target_fqdn",value:host}]}]}));
    expect((await POST(new Request(url,{method:"POST",headers,body:JSON.stringify(events)}))).status).toBe(200);
    expect((await get("&queue=&q="+host)).rows).toEqual([]);
    const groups=(await get("&view=observing&queue=&source=crowdsec&q="+host)).rows;
    expect(groups).toHaveLength(4);
    const group=groups.find((g:{sourceIp:string})=>g.sourceIp==="192.0.2.1");
    expect((await get("&queue=&source=crs&q="+host)).rows).toEqual([]);
    expect((await GET(new Request(url+"&queue=&source=invalid",{headers}))).status).toBe(400);
    const key="&view=observing&queue="+group.key;
    expect((await GET(new Request(url+key))).status).toBe(401);
    for(const q of ["&status=observing","&view=observing&queue="]){
      const rows=(await get(q)).rows.filter((r:{host:string})=>r.host===host);
      expect(rows).toHaveLength(4);
      expect(rows).toEqual(expect.arrayContaining([expect.objectContaining({sourceIp:"192.0.2.1",sourceBasis:"peer"}),
        expect.objectContaining({sourceIp:"192.0.2.2",sourceBasis:"proxy"})]));
      expect(rows.filter((r:{sourceIp?:string|null})=>!r.sourceIp)).toHaveLength(2);
      expect(JSON.stringify(rows)).not.toContain("192.0.2.3");
    }
    expect((await get(key)).rows).toMatchObject([{sourceIp:"192.0.2.1"}]);
    await prisma.apiVisit.deleteMany({where:{agentId:uid}});
    expect(JSON.stringify((await get(key)).rows)).not.toContain("192.0.2.");
  }finally{
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("reconciles dismissals immediately without closing unrelated signals or suppressing recurrence",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const host=randomUUID()+".test",url="http://localhost/api/v1/external-alerts?provider=sigma";
  const input={host,timestamp:new Date().toISOString(),level:"high"};
  const patch=(id:string,action="dismiss")=>PATCH(new Request(url,{headers,method:"PATCH",body:JSON.stringify({id,action})}));
  const scope={businessName:"待归属 · "+host};
  try{
    expect((await POST(new Request(url,{method:"POST",headers,body:JSON.stringify([
      {...input,rule_id:"one"},{...input,rule_id:"two"},{...input,rule_id:"two",event_id:"extra",level:"low"},
    ])}))).ok).toBe(true);
    await syncIncidents();
    const item=await prisma.incident.findFirstOrThrow({where:scope,include:{signals:true}});
    expect(item.signals).toHaveLength(2);
    const read=()=>prisma.incident.findUniqueOrThrow({where:{id:item.id},include:{signals:true,activities:true}});
    const ids=await prisma.externalAlert.findMany({where:{host},orderBy:[{ruleKey:"asc"},{level:"asc"}]});
    const [first,second,last]=ids;
    expect(await (await patch(first.id)).json()).toMatchObject({remaining:0,outcome:"otherSignals"});
    expect((await read()).signals.filter(s=>!s.endedAt)).toHaveLength(1);
    const detail=await incident(new Request("http://localhost/api/v1/incidents?id="+item.id,{headers}));
    expect(await detail.json()).toMatchObject({activeCount:1,count:2});
    expect((await patch(first.id)).status).toBe(409);
    expect(await (await patch(second.id)).json()).toMatchObject({remaining:1});
    const active=await read();
    expect(active.stage).toBe("pending");
    expect(active.signals.find(s=>!s.endedAt)).toMatchObject({severity:"low",detail:expect.stringContaining("1 条告警")});
    expect(await (await patch(last.id)).json()).toMatchObject({remaining:0,outcome:"closed"});
    const closed=await read();
    expect(closed).toMatchObject({stage:"closed",dueAt:null,verifiedAt:null,endedAt:expect.any(Date),closedAt:expect.any(Date)});
    expect(closed.activities.filter(a=>a.action==="externalClose")).toHaveLength(1);
    const open=await incident(new Request("http://localhost/api/v1/incidents?status=open&q="+host,{headers}));
    expect(await open.json()).toMatchObject({total:0});
    expect((await patch(last.id,"restore")).ok).toBe(true);
    await syncIncidents();
    const next=await prisma.incident.findFirstOrThrow({where:{...scope,endedAt:null}});
    expect(next.previousId).toBe(item.id);
    await prisma.incidentSignal.create({data:{incidentId:next.id,kind:"risk",sourceId:host,fingerprint:host,
      title:"独立风险",detail:"",severity:"medium",openedAt:new Date(),lastSeenAt:new Date(),observedAt:new Date(),endpoints:[]}});
    expect(await (await patch(last.id)).json()).toMatchObject({outcome:"otherSignals"});
    expect(await prisma.incident.findUnique({where:{id:next.id}})).toMatchObject({stage:"pending",endedAt:null});
  }finally{
    const alerts=await prisma.externalAlert.findMany({where:{host}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:alerts.map(a=>a.id)}}});
    await prisma.incident.deleteMany({where:scope});
    await prisma.externalAlert.deleteMany({where:{host}});
  }
},20000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps occasional probes out of tasks, escalates repeats and bypasses scoped silence on evidence",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",now=Date.now();
  const asset=await prisma.asset.create({data:{host,endpoints:{create:{method:"GET",normalizedPath:"/test"}}},include:{endpoints:true}});
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const url="http://localhost/api/v1/external-alerts?provider=crowdsec";
  const groups=async(view="pending")=>(await GET(new Request(url+"&queue=&q="+host+"&view="+view,{headers}))).json();
  const visit=async(ip:string,httpStatus=404,sensitive=0)=>prisma.apiVisit.create({data:{id:randomUUID(),agentId:uid,
    endpointId:asset.endpoints[0].id,occurredAt:new Date(httpStatus===404?now-60000:now),httpStatus,
    fingerprint:randomUUID(),observedBy:["network"],bytes:50,sensitive,hashes:[],resumed:false,anonymous:true,
    incomplete:false,alerts:[],ip,sourceBasis:"proxy"}});
  const push=async(ip:string)=>{
    const v=await visit(ip);
    const body={id:v.id,scenario:"crowdsecurity/http-probing",batchPaths:16,start_at:v.occurredAt.toISOString(),
      events:[{meta:[{key:"target_fqdn",value:host}]}]};
    expect((await POST(new Request(url,{method:"POST",headers,body:JSON.stringify(body)}))).ok).toBe(true);
  };
  const patch=(data:object)=>PATCH(new Request(url,{method:"PATCH",headers,body:JSON.stringify(data)}));
  const a="192.0.2.1",b="192.0.2.2",c="192.0.2.3";
  const where={businessName:"待归属 · "+host};
  try{
    await push(a);await push(a);await push(b);await push(b);await push(c);
    await syncIncidents();
    expect((await groups()).rows).toHaveLength(0);
    expect(await prisma.incident.count({where})).toBe(0);
    const watching=(await groups("observing")).rows;
    expect(watching).toHaveLength(3);
    const first=watching.find((g:{sourceIp:string})=>g.sourceIp===a);
    expect(first.hits).toBe(2);
    const {reviewQueue}=await import("@/lib/review-queue");
    const card=(await reviewQueue(false)).rows.find(r=>r.target===host&&r.count===2&&r.webSources?.some(s=>s.ip===a));
    expect(card).toMatchObject({title:"疑似网站路径探测",countLabel:"条告警",state:"watch"});
    expect(card?.probeSummary).toBe("最近一批 · 同来源访问 16 个不同路径");
    expect(card?.details).toContain(card?.probeSummary);
    const mute={action:"mute",id:first.id,hours:24};
    expect((await patch({...mute,hours:72})).status).toBe(400);
    expect((await patch(mute)).ok).toBe(true);
    await push(a);await push(b);await syncIncidents();
    expect((await groups()).rows).toMatchObject([{sourceIp:b,hits:3,severity:"medium"}]);
    expect(await prisma.incident.count({where})).toBe(1);
    await visit(a,200,1);await syncIncidents();
    expect((await groups()).rows).toEqual(expect.arrayContaining([expect.objectContaining({sourceIp:a,severity:"high",probeSignal:4})]));
    expect(await prisma.incidentSignal.count({where:{incident:where,endedAt:null}})).toBe(2);
    expect((await patch({...mute,hours:0})).ok).toBe(true);
    const d="192.0.2.4",e="192.0.2.5",f="192.0.2.6";
    await push(d);await push(e);await push(f);
    const additional=(await groups("observing")).rows;
    const probe=(ip:string)=>additional.find((g:{sourceIp:string})=>g.sourceIp===ip);
    for(const ip of [d,e,f])expect((await patch({...mute,id:probe(ip).id,hours:1})).ok).toBe(true);
    await prisma.attackObservation.create({data:{id:randomUUID(),assetId:asset.id,method:"GET",normalizedPath:"/test",
      observedPort:80,sourceKind:"network",sourceBasis:"proxy",sourceIp:d,occurredAt:new Date(now),
      httpStatus:200,ruleCode:"TEST",outcome:"impact",reason:"test",coverage:"complete"}});
    const success=await visit(e,200);
    await prisma.apiVisit.update({where:{id:success.id},data:{identitySeen:false,anonymous:false}});
    await push(f);await push(f);await push(f);await syncIncidents();
    expect((await groups()).rows).toEqual(expect.arrayContaining([
      expect.objectContaining({sourceIp:d,severity:"high",probeSignal:5}),
      expect.objectContaining({sourceIp:e,severity:"medium",probeSignal:2}),
    ]));
    const later=now+2*3600000;
    await syncIncidents(later);
    expect((await groups("observing")).rows).toEqual(expect.arrayContaining([expect.objectContaining({sourceIp:f,hits:4})]));
    await push(f);await syncIncidents(later);
    expect((await groups()).rows).toEqual(expect.arrayContaining([expect.objectContaining({sourceIp:f,hits:5,probeSignal:1})]));
    await syncIncidents(now+25*3600000);
    expect((await groups("observing")).rows).toHaveLength(0);
    expect(await prisma.externalAlert.count({where:{host,status:"archived"}})).toBe(1);
    expect((await groups()).rows).toHaveLength(5);
  }finally{
    const alerts=await prisma.externalAlert.findMany({where:{host}});
    const ids=alerts.flatMap(r=>r.probeKey?[r.probeKey]:[]);
    await prisma.probeMute.deleteMany({where:{key:{in:ids}}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[...ids,...alerts.map(r=>r.id)]}}});
    await prisma.incident.deleteMany({where});
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
},20000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("isolates relay frequency per node and retains verified impact and resolved clients",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",gateway="10.0.0.141",wan="198.51.100.5",client="192.0.2.10";
  const asset=await prisma.asset.create({data:{host,endpoints:{create:{method:"GET",normalizedPath:"/test"}}},include:{endpoints:true}});
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const url="http://localhost/api/v1/external-alerts?provider=crowdsec";
  const groups=async(view:string)=>(await (await GET(new Request(url+"&queue=&q="+host+"&view="+view,{headers}))).json()).rows;
  const occurredAt=new Date(Date.now()-60000);
  const batch=async(ip:string,agentId:string=uid,sourceBasis="peer",amount=3)=>{
    const visits=Array.from({length:amount},()=>({id:randomUUID(),agentId,endpointId:asset.endpoints[0].id,
      occurredAt,httpStatus:404,fingerprint:randomUUID(),observedBy:["network"],bytes:50,sensitive:0,hashes:[],
      resumed:false,anonymous:true,incomplete:false,alerts:[],ip,peerIp:gateway,sourceBasis}));
    await prisma.apiVisit.createMany({data:visits});
    const events=visits.map(v=>({id:v.id,scenario:"crowdsecurity/http-probing",start_at:occurredAt.toISOString(),
      events:[{meta:[{key:"target_fqdn",value:host}]}]}));
    expect((await POST(new Request(url,{method:"POST",headers,body:JSON.stringify(events)}))).ok).toBe(true);
  };
  try{
    vi.stubEnv("OCULA_NODE_IP_MAP",uid+"="+gateway+"="+wan);
    vi.stubEnv("OCULA_LOCAL_HOPS",uid+"@10.0.0.142");
    vi.stubEnv("OCULA_TRUSTED_PROXY_HOPS",uid+"@10.0.0.143");
    await batch(gateway,uid,"peer",5);
    await batch(wan);await batch("10.0.0.142");await batch("10.0.0.143");
    await batch(gateway,"other","peer",2);
    await batch(client,uid,"proxy");
    await syncIncidents();
    expect(await groups("pending")).toMatchObject([{sourceIp:client,probeSignal:1}]);
    expect(await groups("observing")).toEqual(expect.arrayContaining([
      expect.objectContaining({sourceIp:gateway,relay:true,hits:5}),
      expect.objectContaining({sourceIp:gateway,relay:false,hits:2}),
    ]));
    await batch(gateway,"other","peer",1);
    await prisma.attackObservation.create({data:{id:randomUUID(),assetId:asset.id,method:"GET",normalizedPath:"/test",
      observedPort:80,sourceKind:"network",sourceBasis:"peer",sourceIp:wan,occurredAt:new Date(),
      httpStatus:200,ruleCode:"TEST",outcome:"impact",reason:"test",coverage:"complete"}});
    await syncIncidents();
    expect(await groups("pending")).toEqual(expect.arrayContaining([
      expect.objectContaining({sourceIp:gateway,hits:3,probeSignal:1}),
      expect.objectContaining({sourceIp:wan,relay:true,probeSignal:5}),
    ]));
  }finally{
    vi.unstubAllEnvs();
    await prisma.incident.deleteMany({where:{businessName:"待归属 · "+host}});
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
},20000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("shows pending sources only, respecting stopped engines across nodes without hiding history",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const read=async(provider="auto")=>(await GET(new Request("http://localhost/api/v1/external-alerts?provider="+provider,{headers:{cookie}}))).json();
  const host=randomUUID()+".test";
  const engine=(provider:string,running:boolean,key=provider)=>({host,port:22,fingerprint:"test",engine:key,provider,snapshot:{running,installed:true}});
  try{
    await prisma.engineInstallation.createMany({data:[engine("crs",true),engine("zap",false),engine("suricata",false),engine("suricata",true,"live")]});
    await prisma.externalAlert.createMany({data:["zap","sigma","suricata"].map(provider=>({id:randomUUID(),host,provider,level:"low",ruleKey:"demo"}))});
    expect(await read()).toMatchObject({cards:["suricata","sigma"],rows:[{provider:"suricata"}]});
    await prisma.engineInstallation.updateMany({where:{host,engine:"live"},data:{snapshot:{running:false,installed:true}}});
    expect(await read()).toMatchObject({cards:["sigma"],rows:[{provider:"sigma"}]});
    await prisma.externalAlert.updateMany({where:{host,provider:"sigma"},data:{status:"dismissed"}});
    expect(await read()).toMatchObject({cards:[],rows:[]});
    expect(await read("zap")).toMatchObject({cards:[],rows:[{provider:"zap"}]});
  }finally{
    await prisma.externalAlert.deleteMany({where:{host}});
    await prisma.engineInstallation.deleteMany({where:{host}});
  }
});
