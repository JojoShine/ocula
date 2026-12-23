import { randomUUID } from "node:crypto";
import { expect,it } from "vitest";
import prisma from "@/lib/prisma";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { memberLogin } from "@/lib/incident-access";
import { initialDispatch } from "@/lib/incident-scheduler";
import { GET,POST } from "./route";
import { GET as members,POST as save } from "./members/route";
import { GET as inbox,POST as read } from "./inbox/route";
import { POST as password } from "../auth/password/route";
import { GET as viewer } from "../viewer/route";
import { GET as devices } from "../devices/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("enforces assignment, viewer scope, review, handover and session revocation",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const id=randomUUID(),other=randomUUID(),names=["one","two","reader"].map(n=>n+id);
  const admin=createSessionToken(getAdminCredentials().username);
  const request=(token:string,body?:object,q="")=>new Request("https://localhost/api/v1/incidents?"+q,{
    headers:{cookie:SESSION_COOKIE_NAME+"="+token,"content-type":"application/json"},
    ...(body?{method:"POST",body:JSON.stringify(body)}:{})});
  const get=(t:string,q:string)=>GET(request(t,undefined,q));
  const config=(idx:number)=>({username:names[idx],enabled:true,role:"owner",businessIds:[id],accountType:idx===2?"viewer":"collaborator"});
  const ticket=(businessId:string)=>({businessId,businessName:businessId,owner:"",importance:"一般",openedAt:new Date(),lastSeenAt:new Date()});
  const all=[id,other];
  try{
    await prisma.businessSystem.createMany({data:all.map(key=>({id:key,name:key,environment:"test",unit:"",owner:"",importance:"一般",rules:[]}))});
    const accounts=await Promise.all(names.map(async(username,i)=>{
      const current=randomUUID(),next=randomUUID();
      expect((await save(request(admin,{...config(i),password:current}))).status).toBe(200);
      const login=await memberLogin(username,current);
      expect(login?.role).toBe("reset");
      const token=createSessionToken(username,3600,Date.now(),login!);
      expect((await get(token,"status=all")).status).toBe(401);
      expect((await password(request(token,{current,password:next}))).status).toBe(200);
      expect((await get(token,"status=all")).status).toBe(401);
      const fresh=await memberLogin(username,next);
      expect(fresh?.role).toBe(i===2?"viewer":"owner");
      return {token:createSessionToken(username,3600,Date.now(),fresh!),id:fresh!.memberId};
    }));
    const [a,b,v]=accounts.map(x=>x.token);
    await prisma.businessSystem.update({where:{id},data:{defaultAssigneeId:accounts[0].id}});
    const first=await prisma.$transaction(async tx=>{
      const dispatch=await initialDispatch(tx,id,"",[],new Date());
      const row=await tx.incident.create({data:{...ticket(id),...dispatch.fields}});
      await dispatch.notify(row);
      return row;
    });
    expect(first.assigneeMemberId).toBe(accounts[0].id);
    const second=await prisma.incident.create({data:ticket(id)});
    const third=await prisma.incident.create({data:ticket(other)});
    const detail="id="+first.id;
    const perform=(token:string,action:string,revision:number,options:object={})=>POST(request(token,{id:first.id,revision,action,...options}));
    const list=async(token:string,q="status=all")=>(await get(token,q)).json();
    expect((await list(a)).total).toBe(1);
    expect((await list(b)).total).toBe(0);
    expect((await list(v)).total).toBe(2);
    expect((await get(a,"id="+second.id)).status).toBe(404);
    expect((await get(v,"id="+third.id)).status).toBe(404);
    expect((await list(v,detail)).allowed).toEqual([]);
    expect((await perform(v,"claim",0)).status).toBe(403);
    expect((await read(request(v,{all:true}))).status).toBe(403);
    expect((await devices(request(v))).status).toBe(401);
    expect((await members(request(v))).status).toBe(401);
    expect((await viewer(request(a,undefined,"section=health"))).status).toBe(403);
    for(const section of ["health","assets","devices","facts","alerts","external-alerts"]){
      const result=await viewer(request(v,undefined,"section="+section));
      expect(result.status).toBe(200);
      expect((await result.json()).businesses).toEqual([{name:id,id}]);
    }
    expect((await perform(a,"assign",0,{assignee:names[1]})).status).toBe(403);
    expect((await perform(admin,"assign",0,{assignee:names[2]})).status).toBe(400);
    expect((await perform(a,"claim",0)).status).toBe(200);
    expect((await perform(a,"suggestFalse",1,{body:"核对"})).status).toBe(200);
    expect((await list(a,detail)).stage).toBe("review");
    expect((await perform(admin,"returnReview",2,{body:"补充"})).status).toBe(200);
    expect((await perform(a,"submitReview",3,{body:"已补充"})).status).toBe(200);
    expect((await perform(admin,"assign",4,{assignee:names[1]})).status).toBe(200);
    expect((await get(a,detail)).status).toBe(404);
    expect((await perform(a,"note",5,{body:"old"})).status).toBe(404);
    expect((await (await inbox(request(a))).json()).total).toBe(0);
    expect((await (await inbox(request(b))).json()).unread).toBe(1);
    expect((await list(b,detail)).allowed).toEqual(["claim"]);
    expect((await save(request(admin,{...config(1),revision:1,enabled:false}))).status).toBe(200);
    expect((await get(b,detail)).status).toBe(401);
    expect((await prisma.incident.findUniqueOrThrow({where:{id:first.id}})).assignee).toBeNull();
    expect((await save(request(admin,{...config(0),revision:1,accountType:"viewer",allBusinesses:true,businessIds:[]}))).status).toBe(200);
    expect((await prisma.businessSystem.findUniqueOrThrow({where:{id}})).defaultAssigneeId).toBeNull();
    const global=createSessionToken(names[0],3600,Date.now(),{memberId:accounts[0].id,revision:2});
    expect((await get(global,"id="+third.id)).status).toBe(200);
  }finally{
    const cases=await prisma.incident.findMany({where:{businessId:{in:all}},select:{id:true}});
    await prisma.auditLog.deleteMany({where:{OR:[{actor:{in:names}},{targetId:{in:[...names,...cases.map(r=>r.id)]}}]}});
    await prisma.incident.deleteMany({where:{businessId:{in:all}}});
    await prisma.incidentMember.deleteMany({where:{username:{in:names}}});
    await prisma.businessSystem.deleteMany({where:{id:{in:all}}});
  }
},20000);
