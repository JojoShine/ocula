import {z} from "zod";
import {jsonError,requireAdminSession,requireReadSession} from "@/lib/api-auth";
import {devicePublicKey,unsealBoundCredential} from "@/lib/ssh-monitor";
import {engine,isFeed,running,sources,sync,syncDue} from "@/lib/intel-sync";
import {names,period,type Source} from "@/lib/intel-formats";
import {scan,landing} from "@/lib/intel-match";
import prisma from "@/lib/prisma";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const [rows,active,cve,scans,nodes,subscriptions]=await Promise.all([
    prisma.intelSource.findMany(),running(),
    prisma.hostAdvisoryCatalog.findUnique({where:{id:1},select:{lastSyncAt:true,lastSyncStatus:true,lastSyncDetails:true,lastSyncError:true,syncIntervalHours:true,autoSync:true}}),
    prisma.intelScan.findMany(),prisma.agentNode.findMany({where:{mode:"unified",status:"active"},select:{name:true,id:true,statsJson:true}}),
    prisma.ruleSource.findMany({where:{url:{not:null}},select:{name:true,enabled:true,checkedAt:true,lastError:true,version:true}})
  ]);
  const mirror=rows.find(r=>r.id==="relay"&&r.enabled&&r.version!=="publish")?.version;
  const configured=!!(mirror||process.env.OCULA_ABUSECH_KEY||rows.find(r=>r.id==="auth")?.sealed);
  return Response.json({
    admin:auth.isAdmin,configured,mirror,publicKey:auth.isAdmin&&!mirror&&!process.env.OCULA_ABUSECH_KEY?devicePublicKey():null,
    sources:sources.map(id=>{
      const row=rows.find(s=>s.id===id);
      const inactive=engine(id)&&!active.has(id);
      const due=+(row?.checkedAt??0)+(row?.failures?(mirror&&isFeed(id)?0.25:1):period(id))*3600000;
      const disabled=inactive||row?.enabled===false||isFeed(id)&&!configured;
      return {id,name:names[id],hours:period(id),feed:isFeed(id),inactive,enabled:row?.enabled??true,count:row?.count??0,
        version:row?.version,previous:row?.prior,checked:row?.checkedAt,success:row?.successAt,failures:row?.failures??0,
        stale:!disabled&&!!row?.checkedAt&&Date.now()>due+3600000&&(!row?.successAt||Date.now()- +row.successAt>period(id)*7200000),
        error:row?.error,next:disabled?null:new Date(Math.max(due,Date.now())),busy:!!row?.lease&& +row.lease>Date.now()};
    }),cve,subscriptions:subscriptions.map(({lastError,...v})=>({...v,failed:!!lastError})),
    scans:scans.flatMap(s=>{
      const n=nodes.find(n=>n.id===s.agentId),x=scan.safeParse(s.sample).data;
      const report=z.object({host:z.object({landing:landing.omit({files:true})})}).safeParse(n?.statsJson).data;
      return n&&x?[{name:n.name,landing:report?.host.landing,at:s.at,files:x.files.length,scanned:x.scanned,skipped:x.skipped,errors:x.errors,yara:x.yara}]:[];
    })
  },{headers:{"Cache-Control":"no-store"}});
}

const id=z.custom<Source>(x=>typeof x==="string"&&Object.hasOwn(names,x));
const command=z.discriminatedUnion("action",[
  z.object({action:z.literal("key"),sealed:z.string().min(80).max(2048)}),
  z.object({action:z.literal("switch"),id,enabled:z.boolean()}),
  z.object({action:z.literal("sync"),id}),
  z.object({action:z.literal("rollback"),id}),
  z.object({action:z.literal("import"),id,text:z.string().max(4000000),sha256:z.string().regex(/^[a-f0-9]{64}$/)})
]);
export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(!req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请求格式不符",415);
  if(Number(req.headers.get("content-length"))>6000000)return jsonError("文件过大",413);
  const data=command.safeParse(await req.json().catch(()=>null)).data;
  if(!data)return jsonError("请检查来源、文件格式和摘要");
  const actor=auth.username;
  if(data.action==="key"||data.action==="switch"){
    const target=data.action==="key"?"auth":data.id;
    if(data.action==="key"){
      const relay=await prisma.intelSource.findUnique({where:{id:"relay"}});
      if(relay?.enabled&&relay.version!=="publish")return jsonError("当前使用情报镜像，请在源站更新密钥");
      if(process.env.OCULA_ABUSECH_KEY)return jsonError("已由环境变量提供密钥");
      try{
        if(!/^[\w-]{12,160}$/.test(unsealBoundCredential("intel:abuse.ch",data.sealed)))throw Error();
      }catch{return jsonError("密钥格式不正确或无法解密")}
    }
    const change=data.action==="key"?{sealed:data.sealed}:{enabled:data.enabled};
    await prisma.$transaction(async tx=>{
      await tx.intelSource.upsert({where:{id:target},create:{id:target,...change},update:change});
      if(data.action==="key")await tx.intelSource.updateMany({where:{id:{in:sources.filter(isFeed)}},data:{checkedAt:null}});
      await tx.auditLog.create({data:{actor,action:"intel."+data.action,targetType:"intel",targetId:target,
        detailJson:data.action==="key"?{}:{enabled:data.enabled}}});
    });
    if(data.action==="key")void syncDue().catch(()=>console.warn("[ocula] sync deferred"));
  }else if(data.action==="sync"&&data.id==="urlhaus"){
    void sync(data.id,actor).catch(()=>console.warn("[ocula] URLhaus sync deferred"));
    return Response.json({ok:true},{status:202});
  }else{
    const error=await sync(data.id,actor,data.action==="import"?data:data.action==="rollback"?{rollback:true}:undefined);
    if(error)return jsonError(error,409);
  }
  return Response.json({ok:true});
}
