import { expect, it } from "vitest";
import prisma from "../prisma";
import { recentChecks } from "../recent-checks";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("limits checks per monitor and keeps newest first", async () => {
  const db = new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const ids:string[] = [];
  try {
    for (const port of [8101,8102]) {
      const monitor = await prisma.serviceMonitor.create({data:{
        name:"test",kind:"http",host:"recent-checks.invalid",port,path:"/",ifIndex:0,paused:true,
        checks:{create:Array.from({length:21},(_,ms)=>({
          at:new Date(1000*ms),ok:ms%2===0,ms,message:"",metrics:{},
        }))},
      }});
      ids.push(monitor.id);
    }
    const all = await recentChecks(prisma,3);
    for (const id of ids) expect(all.get(id)?.map(c=>c.ms)).toEqual([20,19,18]);
    const page = await recentChecks(prisma,1,[ids[0]]);
    expect([...page.keys()]).toEqual([ids[0]]);
    expect(page.get(ids[0])?.map(c=>c.ms)).toEqual([20]);
    expect((await recentChecks(prisma,20,ids)).get(ids[1])).toHaveLength(20);
    expect((await recentChecks(prisma,1,[])).size).toBe(0);
  } finally {
    await prisma.serviceMonitor.deleteMany({where:{id:{in:ids}}});
  }
});
