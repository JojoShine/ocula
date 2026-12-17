import {randomUUID} from "node:crypto";
import {expect,it} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import type {Inventory} from "@/lib/business";
import prisma from "@/lib/prisma";
import {GET,POST} from "./route";

it.runIf(process.env.OCULA_TEST_PREFIXES==="1")("rechecks prefix previews and claims existing and future APIs without overwriting assignments",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/prefix_test"]);
  const url="http://localhost/api/v1/businesses";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const get=async(scope:string,extra=""):Promise<Inventory>=>{
    const response=await GET(new Request(url+"?scope="+scope+extra,{headers:{cookie}}));
    expect(response.status).toBe(200);
    return response.json();
  };
  const claim=(keys:string[],target:object)=>POST(new Request(url,{method:"POST",headers:{cookie,"content-type":"application/json"},
    body:JSON.stringify({action:"claimPrefixes",keys,target})}));
  const name=randomUUID();
  const asset=await prisma.asset.create({data:{host:name+".example.test"}});
  const add=(path:string)=>prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath:path,method:"GET"}});
  try {
    expect((await POST(new Request(url,{method:"POST"}))).status).toBe(401);
    for (const path of ["/shop","/accounts","/users","/billing","/finance","/mobile"]) {
      await add(path+"/list");await add(path+"/detail");
    }
    const first=(await get("unassigned")).suggestions!;
    expect(first.total).toBe(6);
    expect(first.rows).toHaveLength(5);
    expect((await get("unassigned","&prefixPage=2")).suggestions!.rows).toHaveLength(1);
    const [a,b,c]=first.rows;
    await add(a.rule.path+"/new");
    expect((await claim([a.key,b.key],{name})).status).toBe(409);
    expect(await prisma.businessSystem.count({where:{name}})).toBe(0);
    const saved=await claim([b.key,c.key],{name});
    expect(saved.status).toBe(200);
    const {id}=await saved.json();
    expect((await claim([b.key],{id})).status).toBe(409);
    expect((await get(id)).total).toBe(4);
    await add(b.rule.path+"/future");
    expect((await get(id)).total).toBe(5);
    const fresh=(await get("unassigned")).suggestions!.rows.find(g=>g.rule.path===a.rule.path)!;
    expect((await claim([fresh.key],{id})).status).toBe(200);
    expect((await get(id)).total).toBe(8);
    expect((await prisma.businessSystem.findUniqueOrThrow({where:{id}})).rules).toHaveLength(3);
    expect(await prisma.apiEndpoint.count({where:{assetId:asset.id,businessId:{not:null}}})).toBe(0);
  } finally {
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.businessSystem.deleteMany({where:{name}});
  }
});
