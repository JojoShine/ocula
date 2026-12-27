import {detectorStatus} from "@/lib/agent-reporting";
import {isIP} from "node:net";
import {randomBytes} from "node:crypto";
import prisma from "@/lib/prisma";
import {requireAdminSession, requireReadSession,jsonError,parseJsonBody} from "@/lib/api-auth";
import {engineRequest,engineRow,routeError,sensorError,type Engine,type EngineRequest,type EngineEvent,type EngineInventory} from "@/lib/engines";
import {catalog,catalogView,certificate,identity,InstallError,origin,ticket,validTicket} from "@/lib/engine-packages";
import {executeEngine} from "@/lib/engine-ssh";
import {digest} from "@/lib/external-alerts";

export const runtime="nodejs";
const busy=new Set<string>();
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const [devices,installed,groups,data,cert,assets,detector,paused]=await Promise.all([
    prisma.sshDevice.findMany({orderBy:{name:"asc"},select:{name:true,host:true,port:true,username:true,fingerprint:true}}),
    prisma.engineInstallation.findMany({orderBy:{checkedAt:"desc"},select:{host:true,port:true,fingerprint:true,checkedAt:true,lastPushAt:true,snapshot:true}}),
    prisma.$queryRaw<{provider:string;hits:number;pending:number;rules:number}[]>`
      SELECT provider,count(*)::int AS hits,count(*) FILTER(WHERE status='pending')::int AS pending,
        count(DISTINCT "ruleKey")::int AS rules FROM "ExternalAlert" GROUP BY provider`,catalog(),certificate(),
    prisma.asset.findMany({where:{status:"registered",inventoryExcluded:false},select:{host:true,serviceName:true},orderBy:{host:"asc"}}),
    detectorStatus(),
    prisma.agentNode.count({where:{status:"active",mode:"unified",
      collectionPolicy:{path:["reporting","passive"],equals:true},statsJson:{path:["reporting","revision"],equals:"paused"}}})
  ]);
  for(const asset of assets)if(isIP(asset.host)&&!devices.some(d=>d.host===asset.host)&&!installed.some(d=>d.host===asset.host)){
    devices.push({name:asset.serviceName||"主机资产",host:asset.host,port:22,username:"root",fingerprint:""});
  }
  const nodes=installed.map(({checkedAt,lastPushAt,snapshot,...row})=>({...row,row:engineRow.parse(snapshot),
    checkedAt:checkedAt.toISOString(),lastPushAt:lastPushAt?.toISOString()??null}));
  const result:EngineInventory={devices,nodes,detector,paused,serverTime:Date.now(),
    pending:Object.fromEntries(groups.map(g=>[g.provider,g.pending])),alerts:Object.fromEntries(groups.map(g=>[g.provider,g.hits])),
    hitRules:Object.fromEntries(groups.map(g=>[g.provider,g.rules])),
    catalog:await catalogView(data),certificate:!!cert,relayHost:origin?.match(/^https:\/\/([\w.-]+)$/)?.[1]};
  return Response.json(result,{headers:{"Cache-Control":"private, no-store"}});
}

async function run(s:EngineRequest,actor:string,send:(e:EngineEvent)=>void){
  const target={host:s.host,port:s.port},fingerprint=s.fingerprint;
  const pinned=await prisma.sshDevice.findUnique({where:{host_port:target},select:{fingerprint:true}});
  const registered=await prisma.engineInstallation.findMany({where:target,select:{id:true,engine:true,fingerprint:true,checkedAt:true}});
  if((pinned&&pinned.fingerprint!==fingerprint)||registered.some(r=>r.fingerprint!==fingerprint))
    throw new InstallError("已登记的主机指纹不匹配，已停止连接");
  const selected=(k:string)=>registered.some(r=>r.engine===k);
  if(s.action!=="adopt"&&s.action!=="install"&&s.action!=="logs"&&s.keys.some(k=>!selected(k)))
    throw new InstallError("请先纳管已发现的引擎");
  if(s.action==="install"&&s.keys.some(selected))throw new InstallError("请勿覆盖已管理的引擎");
  const tokens:Partial<Record<Engine,string>>={};
  const audit=(status:string)=>prisma.auditLog.create({data:{actor,action:"engine."+s.action,targetType:"engine_host",
    targetId:s.host+":"+s.port,detailJson:{engines:s.keys,mode:s.mode,status}}});
  await audit("started");
  const issued:string[]=[];
  let applied=false;
  try{
    if(s.action==="install"){
      // A separate write-only identity per installation leaves every existing sender valid.
      for(const k of s.keys){
        const token="ocula_feed_"+randomBytes(32).toString("hex");
        tokens[k]=token;
        const row=await prisma.engineInstallation.create({data:{...target,fingerprint,engine:k,
          provider:k==="live"?"suricata":k,tokenHash:digest(token),
          snapshot:{key:k,pending:true,installed:false,running:false,version:null,rules:null,at:null,checked:null,
            alerts:null,memory:null,cpu:null,logs:[]}},select:{id:true}});
        issued.push(row.id);
      }
    }
    const report=await executeEngine(s,tokens,send);
    if((s.action==="install"||s.action==="adopt")&&report.rows.some(row=>s.keys.includes(row.key)&&!row.installed))
      throw new InstallError("未发现对应的 Ocula 安装，未纳管");
    applied=true;
    await prisma.$transaction(async tx=>{
      if(s.action==="remove")await tx.engineInstallation.deleteMany({where:{...target,fingerprint,engine:{in:s.keys}}});
      for(const row of report.rows){
        const snapshot={...row,logs:[]};
        const where={...target,engine:row.key};
        if(s.action==="adopt"&&s.keys.includes(row.key)&&!selected(row.key)){
          await tx.engineInstallation.create({data:{...where,fingerprint,snapshot,provider:row.key==="live"?"suricata":row.key}});
        }else if(selected(row.key)||s.action==="install"&&s.keys.includes(row.key)){
          // A restart can leave a reservation behind. Only a fresh, pinned inspection
          // with no active installer may release one that never reported a result.
          const prior=registered.find(v=>v.engine===row.key);
          if(s.action==="inspect"&&!row.installed&&prior){
            const removed=await tx.engineInstallation.deleteMany({where:{id:prior.id,fingerprint,
              checkedAt:prior.checkedAt,lastPushAt:null,snapshot:{path:["pending"],equals:true}}});
            if(removed.count)continue;
          }
          if(row.key==="live"&&row.installed){
            // Preserve the latest independent counter report across SSH inspections.
            await tx.$executeRaw`UPDATE "EngineInstallation"
              SET snapshot=${JSON.stringify(snapshot)}::jsonb || jsonb_build_object('metrics',snapshot->'metrics'), "checkedAt"=now()
              WHERE host=${s.host} AND port=${s.port} AND engine='live' AND fingerprint=${fingerprint}`;
          }else{
            await tx.engineInstallation.updateMany({where:{...where,fingerprint},data:{snapshot,checkedAt:new Date()}});
          }
        }
      }
    });
    await audit("ok");
    send({report,proof:ticket(identity(s)),step:"done"});
  }catch(e){
    if(!applied&&issued.length)await prisma.engineInstallation.deleteMany({where:{id:{in:issued}}});
    await audit("failed");
    throw e;
  }
}

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(!req.headers.get("content-type")?.startsWith("application/json")||req.headers.get("sec-fetch-site")==="cross-site")
    return jsonError("请从控制台操作",403);
  if(Number(req.headers.get("content-length"))>65536)return jsonError("请求过大",413);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const parsed=engineRequest.safeParse(body.data);
  if(!parsed.success){
    const routeIssue=parsed.error.issues.find(i=>i.path[0]==="routes");
    if(routeIssue)return jsonError(routeError(routeIssue));
    const issue=parsed.error.issues.find(i=>i.path[0]==="sensor");
    return jsonError(issue?sensorError(issue):"请检查 SSH 凭据、引擎选择与配置");
  }
  const s=parsed.data;
  if(s.action!=="inspect"&&!validTicket(identity(s),s.proof))return jsonError("检查已过期，请重新连接",409);
  if(busy.has(s.fingerprint))return jsonError("该主机已有操作进行中",409);
  busy.add(s.fingerprint);
  let connected=true;
  const stream=new ReadableStream<Uint8Array>({
    async start(controller){
      const encoder=new TextEncoder();
      const send=(event:EngineEvent)=>{if(connected)controller.enqueue(encoder.encode(JSON.stringify(event)+"\n"));};
      const timer=setInterval(()=>send({}),12000);
      try{await run(s,auth.username,send);}
      catch(e){send({error:e instanceof InstallError?e.message:"部署未完成，请检查服务状态及安装包目录"});}
      finally{clearInterval(timer);busy.delete(s.fingerprint);if(connected)controller.close();}
    },
    cancel(){connected=false;}
  });
  return new Response(stream,{headers:{"Content-Type":"application/x-ndjson","Cache-Control":"no-store","X-Accel-Buffering":"no"}});
}
