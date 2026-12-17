import {randomBytes} from "node:crypto";
import {Prisma} from "@prisma/client";
import {z} from "zod";
import {extractBearerToken} from "@/lib/auth";
import {requireAdminSession,jsonError} from "@/lib/api-auth";
import {providers,feedNames} from "@/lib/alert-providers";
import {AlertError,digest,parseAlerts,keepKnownPaths} from "@/lib/external-alerts";
import {PrismaIngestStore,pruneFactEvidences} from "@/lib/ingest";
import {buildPaginationMeta,parsePaginationParams} from "@/lib/pagination";
import prisma from "@/lib/prisma";

const source=z.enum(providers);
const id=z.string().regex(/^[a-f0-9]{64}$/);
const respond=(v:unknown)=>Response.json(v,{headers:{"Cache-Control":"private, no-store"}});
const endpointSelect={id:true,method:true,normalizedPath:true,observedPort:true,asset:{select:{host:true}},business:{select:{name:true}}} as const;
const managed={inventoryExcluded:false,status:{not:"ignored"}};
const states=z.enum(["pending","linked","dismissed"]);

export async function GET(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  if(params.has("candidates")){
    const alert=await prisma.externalAlert.findUnique({where:{id:params.get("candidates")??""}});
    if(!alert)return jsonError("告警不存在",404);
    const q=params.get("q")?.trim().slice(0,120);
    const contains={contains:q,mode:Prisma.QueryMode.insensitive};
    const exact=!q && !!alert.host && !!alert.path && !!alert.method;
    const where:Prisma.ApiEndpointWhereInput=q?{asset:managed,OR:[{asset:{host:contains}},{normalizedPath:contains},{business:{name:contains}}]}:
      {asset:{...managed,host:alert.host??undefined},normalizedPath:alert.path??undefined,
       method:alert.method??undefined,observedPort:alert.port??undefined};
    const {page,pageSize}=parsePaginationParams(params,{defaultPageSize:8,maxPageSize:20});
    const total=q||alert.host?await prisma.apiEndpoint.count({where}):0;
    const pagination=buildPaginationMeta(total,page,pageSize);
    const rows=total?await prisma.apiEndpoint.findMany({where,select:endpointSelect,orderBy:[{lastSeenAt:"desc"},{id:"asc"}],
      skip:(pagination.page-1)*pageSize,take:pageSize}):[];
    return respond({rows,exact,pagination});
  }
  const provider=source.safeParse(params.get("provider"));
  const status=states.safeParse(params.get("status")||"pending");
  if(!provider.success||!status.success)return jsonError("请检查来源和状态");
  const {page,pageSize}=parsePaginationParams(params,{maxPageSize:50});
  const where={provider:provider.data,status:status.data};
  const [feed,groups,pending]=await Promise.all([
    prisma.alertFeed.findUnique({where:{provider:provider.data}}),
    prisma.externalAlert.groupBy({by:["status"],where:{provider:provider.data},_count:true}),
    prisma.externalAlert.groupBy({by:["provider"],where:{status:"pending"},_count:true}),
  ]);
  const counts=Object.fromEntries(groups.map(g=>[g.status,g._count]));
  const pagination=buildPaginationMeta(counts[status.data]??0,page,pageSize);
  const rows=await prisma.externalAlert.findMany({where,take:pageSize,skip:(pagination.page-1)*pageSize,
    orderBy:[{receivedAt:"desc"},{id:"desc"}],include:{fact:{select:{status:true,endpoint:{select:endpointSelect}}}}});
  return respond({rows,pagination,counts,pending:Object.fromEntries(pending.map(g=>[g.provider,g._count])),feed:{enabled:!!feed?.tokenHash,revision:feed?.revision??0,lastPushAt:feed?.lastPushAt}});
}

async function body(req:Request,limit:number){
  if(!/^application\/(?:json|x-ndjson|ndjson)(?:;|$)/i.test(req.headers.get("content-type")??""))
    throw new AlertError("请提交 JSON 或 NDJSON",415);
  const reader=req.body?.getReader();
  if(!reader)throw new AlertError("请求内容为空");
  let bytes=0;
  const parts:Uint8Array[]=[];
  for(;;){
    const {done,value}=await reader.read();
    if(done)break;
    bytes+=value.length;
    if(bytes>limit){await reader.cancel();throw new AlertError("请求过大，请分批提交",413);}
    parts.push(value);
  }
  return Buffer.concat(parts).toString("utf8");
}
function failed(e:unknown){
  if(e instanceof AlertError)return jsonError(e.message,e.status);
  if(e instanceof Prisma.PrismaClientKnownRequestError && ["P2002","P2025","P2034"].includes(e.code))
    return jsonError("状态已变化，请刷新后重试",409);
  return jsonError("告警处理失败，请检查数据库与服务状态",500);
}

export async function POST(req:Request){
  const provider=source.safeParse(new URL(req.url).searchParams.get("provider"));
  if(!provider.success)return jsonError("请选择告警来源");
  const token=extractBearerToken(req.headers.get("authorization"));
  const key=provider.data;
  let actor:string,hash:string|undefined,installation:string|undefined;
  if(req.headers.has("authorization")){
    if(!token||!/^ocula_feed_[0-9a-f]{64}$/.test(token))return jsonError("无效推送凭据",401);
    hash=digest(token);
    if(!await prisma.alertFeed.findFirst({where:{provider:key,tokenHash:hash},select:{provider:true}})){
      installation=(await prisma.engineInstallation.findFirst({where:{provider:key,tokenHash:hash},select:{id:true}}))?.id;
      if(!installation)return jsonError("无效推送凭据",401);
    }
    if(new URL(req.url).searchParams.get("check")==="1")return respond({authorized:true});
    actor=installation?"engine."+installation:"feed."+key;
  }else{
    const auth=requireAdminSession(req);
    if(!auth.ok)return auth.response;
    actor=auth.username;
  }
  try{
    const {rows,skipped}=parseAlerts(key,await body(req,2*1024*1024));
    return respond(await prisma.$transaction(async tx=>{
      if(hash){
        const current=installation
          ?await tx.engineInstallation.updateMany({where:{id:installation,provider:key,tokenHash:hash},data:{lastPushAt:new Date()}})
          :await tx.alertFeed.updateMany({where:{provider:key,tokenHash:hash},data:{lastPushAt:new Date()}});
        if(!current.count)throw new AlertError("凭据已撤销",401);
      }
      await keepKnownPaths(tx,rows);
      const added=rows.length?(await tx.externalAlert.createMany({data:rows,skipDuplicates:true})).count:0;
      const result={added,duplicates:rows.length-added,skipped};
      await tx.auditLog.create({data:{actor,action:"external.import",targetType:"alert_feed",targetId:key,detailJson:result}});
      return result;
    }));
  }catch(e){return failed(e);}
}

const action=z.discriminatedUnion("action",[
  z.object({action:z.literal("rotate"),provider:source,revision:z.number().int().nonnegative()}).strict(),
  z.object({action:z.literal("revoke"),provider:source,revision:z.number().int().positive()}).strict(),
  z.object({action:z.literal("link"),id,endpointId:z.string().min(1).max(128)}).strict(),
  z.object({action:z.literal("dismiss"),id}).strict(),
  z.object({action:z.literal("restore"),id}).strict(),
]);
export async function PATCH(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  try{
    const parsed=action.safeParse(JSON.parse(await body(req,4096)));
    if(!parsed.success)return jsonError("请检查操作参数");
    const cmd=parsed.data;
    const audit={actor:auth.username,action:"external."+cmd.action};
    return respond(await prisma.$transaction(async tx=>{
      if("provider" in cmd){
        const token=cmd.action==="rotate"?"ocula_feed_"+randomBytes(32).toString("hex"):null;
        const data={tokenHash:token?digest(token):null,lastPushAt:null,revision:cmd.revision+1};
        if(cmd.revision)await tx.alertFeed.update({where:{provider:cmd.provider,revision:cmd.revision},data});
        else await tx.alertFeed.create({data:{provider:cmd.provider,...data}});
        await tx.auditLog.create({data:{...audit,targetType:"alert_feed",targetId:cmd.provider}});
        return {token};
      }
      const status=cmd.action==="restore"?"dismissed":"pending";
      const changed=await tx.externalAlert.updateMany({where:{id:cmd.id,status},data:{
        status:cmd.action==="link"?"linked":cmd.action==="restore"?"pending":"dismissed"}});
      if(!changed.count)throw new AlertError("告警状态已变化，请刷新重试",409);
      const target={...audit,targetType:"external_alert",targetId:cmd.id};
      if(cmd.action!=="link"){
        await tx.auditLog.create({data:target});
        return {ok:true};
      }
      const alert=await tx.externalAlert.findUniqueOrThrow({where:{id:cmd.id}});
      const endpoint=await tx.apiEndpoint.findFirst({where:{id:cmd.endpointId,asset:managed},include:{asset:true}});
      if(!endpoint)throw new AlertError("关联接口不存在或已被排除",409);
      const provider=source.parse(alert.provider);
      const code="EXT_FEED_"+provider.toUpperCase()+"_"+digest(alert.ruleKey).slice(0,24).toUpperCase();
      const name=feedNames[provider]+" · "+alert.ruleKey;
      const rule=await tx.riskRule.upsert({where:{code},update:{},create:{
        code,name,description:"外部引擎记录的告警，需结合原系统证据和业务授权核实影响。",
        remediation:"按来源和规则编号回查原始告警，确认影响范围与根因，修复后在原检测系统复核。",
        category:"external_alert",mode:"observe",severity:"low",isBuiltin:false,
      }});
      if(!rule.enabled || rule.category!=="external_alert")throw new AlertError("该外部告警规则不可用",409);
      const prior=await tx.riskFact.findUnique({where:{assetId_endpointId_ruleId:{
        assetId:endpoint.assetId,endpointId:endpoint.id,ruleId:rule.id}}});
      if(prior&&["fixed","accepted","false_positive"].includes(prior.status))throw new AlertError("已有处置结论，请先复核原风险",409);
      const occurredAt=alert.observedAt??alert.receivedAt;
      const {fact}=await new PrismaIngestStore(tx).upsertRiskFact({asset:endpoint.asset,endpoint,method:endpoint.method,
        eventAuthType:"unknown",affectedRecords:1,occurredAt,rule:{...rule,mode:"observe"}});
      if(!fact)throw new AlertError("该风险已排除",409);
      await tx.riskFact.update({where:{id:fact.id},data:{source:"external",...(prior&&prior.firstSeenAt>occurredAt?{firstSeenAt:occurredAt}:{})}});
      const reason=name+" · 来源等级 "+alert.level+" · "+(alert.observedAt?"事件时间":"接收时间")+" · 由管理员关联，请回查原系统核实影响。";
      await tx.factEvidence.create({data:{factId:fact.id,occurredAt,authType:"unknown",httpStatus:alert.httpStatus??0,
        matchedCount:1,maskedRequestJson:{externalAlert:alert.id,receivedTime:!alert.observedAt,riskReview:{confidence:"watch",reason}}}});
      await pruneFactEvidences(tx,fact.id);
      await tx.externalAlert.update({where:{id:cmd.id},data:{factId:fact.id}});
      await tx.auditLog.create({data:{...target,detailJson:{factId:fact.id,endpointId:endpoint.id}}});
      return {factId:fact.id};
    },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable}));
  }catch(e){return e instanceof SyntaxError?jsonError("请提交有效 JSON"):failed(e);}
}
