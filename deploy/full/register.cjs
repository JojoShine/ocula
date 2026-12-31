// Run only through docker exec with stdin from the local root installer.
// The reservation is atomic. No credentials go into arguments, logs or the image.
const {PrismaClient}=require("@prisma/client");
const {randomBytes,createHash}=require("node:crypto");
const {engineRow}=require("./src/lib/engines.ts");
const {providers}=require("./src/lib/alert-providers.ts");
const db=new PrismaClient();
const [host,fingerprint,action,report]=process.argv.slice(2);
const target={host,port:22};
const keys=[...providers].sort();
const pending={pending:true,installed:false,running:false,version:null,rules:null,at:null,
  checked:null,alerts:null,memory:null,cpu:null,logs:[]};

async function register(tx){
  if(process.stdout.isTTY||!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)||
    process.env.OCULA_CONSOLE_URL!=="https://"+host||!["reserve","finish"].includes(action))throw Error();
  const existing=await tx.engineInstallation.findMany({where:{...target,engine:{in:keys}}});
  const device=await tx.sshDevice.findUnique({where:{host_port:target},select:{fingerprint:true}});
  if(device&&device.fingerprint!==fingerprint||existing.some(row=>row.fingerprint!==fingerprint))throw Error();
  const tokens={};
  if(action==="reserve"){
    // Never replace an in-use registration. A clean retry may reclaim only our own incomplete batch.
    if(existing.length){
      if(existing.length!==keys.length||existing.some(r=>!r.snapshot.freshInstall||!r.snapshot.pending||r.lastPushAt))throw Error();
      const removed=await tx.engineInstallation.deleteMany({where:{id:{in:existing.map(r=>r.id)},lastPushAt:null}});
      if(removed.count!==keys.length)throw Error();
    }
    for(const engine of keys){
      const token="ocula_feed_"+randomBytes(32).toString("hex");
      tokens[engine]=token;
      await tx.engineInstallation.create({data:{...target,fingerprint,engine,provider:engine,
        tokenHash:createHash("sha256").update(token).digest("hex"),snapshot:{key:engine,...pending,freshInstall:true}}});
    }
  }else{
    const rows=JSON.parse(report).map(r=>engineRow.parse(r));
    if(existing.length!==keys.length||rows.length!==keys.length)throw Error();
    for(const engine of keys){
      const snapshot=rows.find(r=>r.key===engine);
      if(!snapshot?.running||!snapshot.installed||!snapshot.version||!snapshot.rules)throw Error();
      await tx.engineInstallation.update({where:{host_port_engine:{...target,engine}},data:{snapshot,checkedAt:new Date()}});
    }
  }
  await tx.auditLog.create({data:{actor:"system",action:"engine.install."+action,targetType:"engine_host",
    targetId:host+":22",detailJson:{engines:keys,source:"fresh-install"}}});
  return tokens;
}
db.$transaction(register).then(tokens=>process.stdout.write(JSON.stringify(tokens)))
  .catch(()=>{console.error("引擎登记未完成，请核对本机地址、指纹和已有登记。");process.exitCode=1;})
  .finally(()=>db.$disconnect());
