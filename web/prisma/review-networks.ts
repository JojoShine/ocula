import { createHash } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { z } from "zod";
import { configuredNetworks } from "../src/lib/internal-networks";
import { riskNames } from "../src/lib/traffic-class";

const db=new PrismaClient();
const [op,networks,batch]=process.argv.slice(2);
const publicCodes=new Set(["new","night","port","long","linked"]);
const evidence=z.object({reason:z.string(),confidence:z.string(),related:z.array(z.string()).optional(),details:z.array(z.string())});

async function run(){
  const configured=(process.env.OCULA_INTERNAL_IPS??"").split(",").map(ip=>ip.trim());
  if(!["--preview","--apply"].includes(op) || !networks ||
    networks.split(",").some(range=>!range || !configured.includes(range)))throw Error("请指定本部署已登记的内网范围");
  const match=configuredNetworks(networks);
  await db.$transaction(async tx=>{
    const [lock]=await tx.$queryRaw<{ok:boolean}[]>`SELECT pg_try_advisory_xact_lock(48151726) AS ok`;
    if(!lock.ok)throw Error("分析任务运行中，请稍后重试");
    const risks=await tx.observationRisk.findMany({where:{kind:"egress",status:"open",codes:{hasSome:[...publicCodes]}},orderBy:{id:"asc"}});
    const selected=risks.filter(r=>match(r.subject.split(" / ")[1]));
    const token=createHash("sha256").update(JSON.stringify([networks,selected.map(r=>[r.id,r.codes,r.lastAt])])).digest("hex").slice(0,24);
    const counts={batch:token,selected:selected.length,dismissed:0,retained:0};
    if(op==="--apply" && batch!==token)throw Error("候选集已变化，请重新预览");
    for(const r of selected){
      const before=evidence.parse(r.evidence);
      const codes=r.codes.filter(c=>!publicCodes.has(c));
      const status=codes.length?"open":"dismissed";
      if(codes.length)counts.retained++;else counts.dismissed++;
      if(op==="--preview")continue;
      const reason="部署内网范围已核实，撤回仅适用于公网的判定";
      const next={...before,related:[],confidence:"low",reason:codes.length?reason+"。仍需核实"+codes.map(c=>riskNames[c]??c).join("、"):reason};
      const changed=await tx.observationRisk.updateMany({where:{id:r.id,lastAt:r.lastAt,status:"open"},
        data:{codes,status,note:codes.length?r.note:reason,evidence:next,
          // A new independent internal signal in this hour must still be recorded.
          ...(!codes.length && {key:"reviewed:"+r.id})}});
      if(changed.count!==1)throw Error("存在并发处置，请重试");
      await tx.auditLog.create({data:{actor:"system:network-review",action:"observations.network-review",
        targetType:"observation",targetId:r.id,detailJson:{batch:token,networks,reason,
          before:{codes:r.codes,status:r.status,confidence:before.confidence,reason:before.reason,related:before.related??[]},
          after:{codes,status}}}});
    }
    return counts;
  },{timeout:30000}).then(counts=>console.log(JSON.stringify(counts)));
}
run().catch(e=>{console.error(e instanceof Error?e.message:"重评失败");process.exitCode=1;}).finally(()=>db.$disconnect());
