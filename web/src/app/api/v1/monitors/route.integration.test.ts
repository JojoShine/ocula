import { randomUUID } from "node:crypto";
import { it,expect,vi } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET,POST } from "./route";
import { GET as inventory,POST as saveBusiness } from "../businesses/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("retires SNMP without exposing, restarting or deleting its checks",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const headers={cookie,"content-type":"application/json"};
  const request=(body:object)=>new Request("http://localhost/",{method:"POST",headers,body:JSON.stringify(body)});
  const host=randomUUID()+".test";
  const target={host,kind:"snmp3",port:161,ifIndex:2,path:"",name:host};
  const old=await prisma.serviceMonitor.create({data:{...target,paused:true,checks:{create:{at:new Date(),ok:true,ms:1,message:"ok",metrics:{}}}}});
  vi.stubEnv("OCULA_MONITOR_HOSTS",host);
  try{
    const web=await prisma.serviceMonitor.create({data:{...target,kind:"https",port:443,ifIndex:0,path:"/health"}});
    const list=await (await GET(new Request("http://localhost/?pageSize=50",{headers}))).json();
    expect(list.rows.map((r:{id:string})=>r.id)).toContain(web.id);
    expect(list.rows.map((r:{id:string})=>r.id)).not.toContain(old.id);
    expect((await GET(new Request("http://localhost/?id="+old.id,{headers}))).status).toBe(404);
    for(const kind of ["snmp2","snmp3"]){
      expect((await POST(request({action:"add",monitor:{...target,kind}}))).status).toBe(403);
    }
    for(const action of ["resume","remove"])expect((await POST(request({action,id:old.id}))).status).toBe(404);
    const data=await (await inventory(new Request("http://localhost/",{headers}))).json();
    expect(data.resources.map((r:{key:string})=>r.key)).not.toContain("monitor:"+old.id);
    const save=await saveBusiness(request({action:"save",name:host,environment:"测试",importance:"一般",rules:[],resources:["monitor:"+old.id]}));
    expect(save.status).toBe(400);
    expect(await prisma.serviceCheck.count({where:{monitorId:old.id}})).toBe(1);
  }finally{
    vi.unstubAllEnvs();
    await prisma.businessSystem.deleteMany({where:{name:host}});
    await prisma.serviceMonitor.deleteMany({where:{host}});
  }
});
