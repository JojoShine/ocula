// Run inside the Web container with a dedicated 32-byte hex secret on stdin.
// tsx src/cli/intel-relay.ts publish | https://source.example/ocula | off
import {readFileSync} from "node:fs";
import {sealBoundCredential} from "../lib/device-seal";
import prisma from "../lib/prisma";
import {devicePublicKey} from "../lib/ssh-monitor";

async function configure(){
  const value=process.argv[2]?.replace(/\/+$/,"");
  if(!value)throw Error("missing mode");
  const enabled=value!=="off";
  let sealed:string|null=null;
  if(enabled){
    if(value!=="publish"){
      const url=new URL(value);
      if(url.protocol!=="https:"||url.username||url.password||url.search||url.hash)throw Error("invalid source");
    }
    const key=readFileSync(0,"utf8").trim(),pub=devicePublicKey();
    if(!pub||!/^[0-9a-f]{64}$/.test(key))throw Error("invalid key");
    sealed=await sealBoundCredential(pub,"intel:relay:"+value,key);
  }
  const config={enabled,version:enabled?value:null,sealed};
  await prisma.$transaction([
    prisma.intelSource.upsert({where:{id:"relay"},create:{id:"relay",...config},update:config}),
    prisma.auditLog.create({data:{actor:"ocula-maintenance",action:"intel.relay.configure",targetType:"intel",targetId:"relay",detailJson:{mode:value}}}),
  ]);
  console.log("已配置情报同步",value);
}
configure().catch(()=>{console.error("情报同步配置失败，请核对模式、HTTPS 地址及密钥");process.exitCode=1})
  .finally(()=>prisma.$disconnect());
