import { createHash } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { changeField, fieldConcern, detectorVersion, weakRequestSignal } from "../src/lib/field-review";

const db=new PrismaClient();
const weakOnly=process.argv.includes("--weak-request");
const [op="--preview",token]=process.argv.slice(2).filter(s=>s!=="--weak-request");
async function review(){
  if(!["--preview","--apply","--rollback"].includes(op) ||
     (op!=="--preview" && !/^[a-f0-9]{24}$/.test(token??"")))throw Error("请先预览并提供批次编号");
  await db.$transaction(async tx=>{
    const rollback=op==="--rollback";
    const rows=await tx.sensitiveField.findMany({where:rollback?{reviewBatch:token,reviewState:"pending"}:
      {reviewRevision:0,reviewState:"active",...(weakOnly?{direction:"request_body",dataType:{in:["jwt","cn_phone","bank_card","china_id_card"]}}:{detectorVersion:null})},orderBy:{id:"asc"},
      include:{endpoint:{select:{normalizedPath:true,resourceKind:true}}}});
    const reasons:Record<string,number>={};
    const selected=rows.flatMap(f=>{
      const reason=rollback?"撤回历史字段复核批次":weakOnly?weakRequestSignal(f):fieldConcern(f,f.endpoint.resourceKind,f.endpoint.normalizedPath);
      if(!reason)return [];
      reasons[reason]=(reasons[reason]??0)+1;
      return [{f,reason}];
    });
    const batch=rollback?token:createHash("sha256").update(JSON.stringify([detectorVersion,selected.map(({f,reason})=>[f.id,f.reviewRevision,weakOnly?f.reviewState:f.lastSeenAt,reason])])).digest("hex").slice(0,24);
    if(op==="--apply" && token!==batch){
      if(await tx.auditLog.findFirst({where:{action:"field.review",detailJson:{path:["batch"],equals:token}},select:{id:true}})){
        console.log("批次已执行，跳过");return;
      }
      throw Error("候选项已变更，请重新预览");
    }
    if(op!=="--preview")for(const {f,reason} of selected){
      await changeField(tx,f,{batch,state:rollback?"active":"pending",reason,actor:"system:field-audit"});
    }
    console.log(JSON.stringify({op,batch,reviewed:rows.length,selected:selected.length,reasons}));
  },{timeout:45000});
}
review().catch(e=>{console.error(e instanceof Error?e.message:"复核失败");process.exitCode=1;}).finally(()=>db.$disconnect());
