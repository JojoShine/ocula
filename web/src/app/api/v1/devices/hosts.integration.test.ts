import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET, POST } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("filters both host sources before pagination and maintains independent tags without credentials",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const id=randomUUID(), name="Ops_Test"+id;
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username),"content-type":"application/json"};
  const url="http://localhost/api/v1/devices";
  const get=(params:string)=>GET(new Request(url+"?view=hosts&"+params,{headers}));
  const list=async(params:string)=>(await get(params)).json();
  const tags=(prefix:string,tags:string[])=>POST(new Request(url,{method:"POST",headers,
    body:JSON.stringify({action:"tags",id:prefix+"-"+id,tags})}));
  const base={name,port:22,username:"reader",authType:"password",fingerprint:"fixture",iface:"",disk:"",
    sealed:"never-expose",nextPollAt:new Date(),sampledAt:new Date(),counters:{}};
  const host={osId:"kylin",interface:"",disk:"",values:{cores:8,memTotal:Math.floor(15.68*2**30)}};
  try{
    await prisma.sshDevice.createMany({data:[
      {...base,id,host:"192.0.2.31",snapshot:host},
      {...base,host:"192.0.2.32",snapshot:{values:{cores:2}}},
      {...base,host:"192.0.2.33",snapshot:{osId:"centos",values:{cores:8,memTotal:32*2**30}}},
    ]});
    await prisma.agentNode.create({data:{id,name:"探针 · "+name,tokenPrefix:"test",tokenHash:id,statsJson:{host:{...host,osId:"kylinos",interfaceIp:"192.0.2.34"}}}});
    expect((await POST(new Request(url,{method:"POST"}))).status).toBe(401);
    expect((await tags("ssh",[" "])).status).toBe(400);
    expect((await tags("ssh",["a".repeat(33)])).status).toBe(400);
    expect((await tags("ssh",[" 政务 ","政务","生产"])).status).toBe(200);
    expect((await tags("agent",["政务"])).status).toBe(200);
    expect((await get("minCores=8&maxCores=4")).status).toBe(400);
    expect((await get("minMemory=-1")).status).toBe(400);
    const q="q="+name.toLowerCase();
    expect((await list(q)).pagination.total).toBe(4);
    expect((await list("q=Ops%25"+id)).pagination.total).toBe(0);
    expect((await list("q=192.0.2.31")).devices[0].id).toBe(id);
    expect((await list("q=192.0.2.34")).agents[0].id).toBe(id);
    expect((await list(q+"&untagged=1")).pagination.total).toBe(2);
    expect((await list(q+"&maxMemory=16")).pagination.total).toBe(2);
    expect((await list(q+"&minCores=8")).pagination.total).toBe(3);
    expect((await list(q+"&maxCores=4")).pagination.total).toBe(1);
    expect((await get("os=bad/id")).status).toBe(400);
    expect((await list(q+"&os=centos")).devices.map((d:{host:string})=>d.host)).toEqual(["192.0.2.33"]);
    expect((await list(q+"&os=unknown")).devices.map((d:{host:string})=>d.host)).toEqual(["192.0.2.32"]);
    expect((await list(q+"&os=ubuntu")).pagination.total).toBe(0);
    const filter=q+"&os=kylin&minCores=8&maxCores=8&minMemory=15.7&maxMemory=15.7&tag=政务&pageSize=1";
    const first=await list(filter);
    expect(first.availableSystems).toEqual(expect.arrayContaining(["centos","kylin","unknown"]));
    expect(first.availableSystems).not.toContain("kylinos");
    expect(first.pagination).toMatchObject({total:2,totalPages:2});
    expect(first.devices[0].hostTags).toEqual(["政务","生产"]);
    expect(JSON.stringify(first)).not.toContain("never-expose");
    const second=await list(filter+"&page=2");
    expect(second.agents[0].hostTags).toEqual(["政务"]);
    expect(second.availableTags).toContain("生产");
    expect((await tags("agent",[])).status).toBe(200);
    expect((await list(filter+"&page=2")).pagination).toMatchObject({total:1,page:1});
    expect((await list("id=ssh-"+id)).devices[0].hostTags).toEqual(["政务","生产"]);
    expect((await prisma.sshDevice.findUniqueOrThrow({where:{id}})).sealed).toBe("never-expose");
    expect(await prisma.auditLog.count({where:{action:"device.tags",targetId:id}})).toBe(3);
    const rename=(name:string,extra:Record<string,string>={})=>POST(new Request(url,{method:"POST",headers,
      body:JSON.stringify({action:"rename",id,name,...extra})}));
    const before=await prisma.sshDevice.update({where:{id},data:{paused:true,lastError:"offline"}});
    expect((await rename("  ")).status).toBe(400);
    expect((await rename("a".repeat(101))).status).toBe(400);
    expect((await rename("new",{host:"192.0.2.99"})).status).toBe(400);
    expect((await rename("new",{sealed:"replacement"})).status).toBe(400);
    expect((await rename("new",{id:randomUUID()})).status).toBe(404);
    const renamed="网关-"+id;
    const response=await rename(" "+renamed+" ");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ok:true});
    expect(await prisma.sshDevice.findUniqueOrThrow({where:{id}})).toEqual({...before,name:renamed});
    expect((await list("q="+encodeURIComponent(renamed))).devices[0].id).toBe(id);
    expect(await prisma.auditLog.count({where:{action:"device.rename",targetId:id}})).toBe(1);
  }finally{
    await prisma.agentNode.deleteMany({where:{id}});
    await prisma.sshDevice.deleteMany({where:{OR:[{name},{id}]}});
    await prisma.auditLog.deleteMany({where:{targetId:id}});
  }
});
