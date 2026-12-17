import {expect,it,vi} from "vitest";
import {randomUUID} from "node:crypto";
import prisma from "@/lib/prisma";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {engines} from "@/lib/engines";
import {executeEngine} from "@/lib/engine-ssh";
import {POST} from "./route";

vi.mock("@/lib/engine-ssh",()=>({executeEngine:vi.fn()}));

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("releases only uncommitted, absent engines after a verified reinspection",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".example.test",port=22,fingerprint="SHA256:"+"a".repeat(43);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const inspect=(fp:string)=>POST(new Request("http://localhost/api/v1/engines",{method:"POST",
    headers:{"content-type":"application/json",cookie},
    body:JSON.stringify({host,port,fingerprint:fp,username:"fixture",authType:"password",password:"fixture",action:"inspect",keys:[]})}));
  const rows=engines.map(key=>({key,installed:key==="sigma",running:key==="sigma",version:null,rules:null,
    at:null,checked:null,alerts:null,memory:null,cpu:null,logs:[]}));
  const report={arch:"x86_64",os:"Linux",cores:2,free:1e10,ram:1e9,docker:true,systemd:true,
    web:"ocula-web",db:"db",port:3200,ready:true,conflicts:[],ifaces:[],errors:[],rows};
  try{
    await prisma.engineInstallation.createMany({data:rows.filter(r=>r.key!=="live").map(r=>({
      host,port,fingerprint,engine:r.key,provider:r.key,lastPushAt:r.key==="zap"?new Date():null,
      snapshot:{...r,installed:false,running:false,pending:r.key!=="crs"}}))});
    expect(await (await inspect("SHA256:"+"b".repeat(43))).text()).toContain("指纹");
    expect(executeEngine).not.toHaveBeenCalled();
    vi.mocked(executeEngine).mockRejectedValueOnce(Error("busy")).mockResolvedValueOnce(report);
    expect(await (await inspect(fingerprint)).text()).toContain("error");
    expect(await prisma.engineInstallation.count({where:{host}})).toBe(5);
    expect(await (await inspect(fingerprint)).text()).toContain("proof");
    const remaining=await prisma.engineInstallation.findMany({where:{host},select:{engine:true}});
    expect(remaining.map(v=>v.engine).sort()).toEqual(["crs","sigma","zap"]);
  }finally{
    await prisma.engineInstallation.deleteMany({where:{host}});
    await prisma.auditLog.deleteMany({where:{targetId:host+":"+port}});
  }
});
