import {authorizedCapture,readCaptures,utf8Collision} from "@/lib/external-capture";
import {guidance} from "@/lib/external-guidance";
import {randomBytes} from "node:crypto";
import {Prisma} from "@prisma/client";
import {z} from "zod";
import {extractBearerToken} from "@/lib/auth";
import {requireAdminSession, requireReadSession,jsonError} from "@/lib/api-auth";
import {prepareProbes,setProbeMute} from "@/lib/probe-policy";
import {providers,probeRule} from "@/lib/alert-providers";
import {AlertError,digest,parseAlerts,keepKnownPaths,withCrowdSources,crowdSources} from "@/lib/external-alerts";
import {dismissExternal,linkExternal,pendingGroups} from "@/lib/external-triage";
import {buildPaginationMeta,parsePaginationParams} from "@/lib/pagination";
import prisma from "@/lib/prisma";

const source=z.enum(providers);
const id=z.string().regex(/^[a-f0-9]{64}$/);
const respond=(v:unknown)=>Response.json(v,{headers:{"Cache-Control":"private, no-store"}});
const endpointSelect={id:true,method:true,normalizedPath:true,observedPort:true,asset:{select:{host:true}},business:{select:{name:true}}} as const;
const managed={inventoryExcluded:false,status:{not:"ignored"}};
const count=z.number().int().nonnegative().safe();
const liveCounters=z.object({
  started:count.positive().max(253402300799),packets:count,http:count,kernelDrops:count,hits:count,
  client:count.default(0),protocol:count,address:count,port:count,domain:count,path:count,invalid:count,malformed:count,
  queued:count,added:count,duplicates:count,failures:count,lost:count,
}).strict().refine(m=>m.client+m.protocol+m.address+m.port+m.domain+m.path+m.invalid+m.added+m.duplicates+m.lost+m.queued<=m.hits);
export type LiveNode={host:string;port:number;metrics:(z.infer<typeof liveCounters>&{receivedAt:string})|null};
const states=z.enum(["pending","linked","dismissed","observing","archived"]);

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  if(params.get("metrics")==="1"&&params.get("provider")==="suricata"){
    const nodes=await prisma.$queryRaw<LiveNode[]>`
      SELECT host, port, snapshot->'metrics' AS metrics FROM "EngineInstallation"
      WHERE engine='live' AND provider='suricata' AND snapshot->>'running' IS DISTINCT FROM 'false' ORDER BY host,port`;
    return respond(nodes);
  }
  if(params.has("queue")){
    const key=params.get("queue");
    const status=params.get("view")==="observing"?"observing":"pending";
    const severity=params.get("severity");
    const feed=params.get("source");
    if(feed&&!source.safeParse(feed).success)return jsonError("请检查告警来源");
    const q=params.get("q")?.trim().toLowerCase();
    const groups=(await pendingGroups(prisma,false,undefined,status)).filter(g=>(!key || g.key===key) && (!feed || g.provider===feed) && (!severity || g.severity===severity)
      && (!q || [g.provider,g.host,g.path,g.method,g.ruleKey,guidance(g.provider,g.ruleKey).title].some(v=>v?.toLowerCase().includes(q))));
    const {page,pageSize}=parsePaginationParams(params,{defaultPageSize:5,maxPageSize:20});
    if(key){
      const group=groups[0];
      const pagination=buildPaginationMeta(group?.hits??0,page,pageSize);
      if(!group)return respond({pagination,rows:[]});
      const {provider,ruleKey,method,host,port,path,probeKey}=group;
      const rows=await prisma.externalAlert.findMany({where:{provider,ruleKey,method,host,port,path,status,probeKey},
        orderBy:[{receivedAt:"desc"},{id:"asc"}],skip:(pagination.page-1)*pageSize,take:pageSize});
      return respond({pagination,rows:(await withCrowdSources(prisma,rows)).map(r=>({...r,mutedUntil:group.mutedUntil}))});
    }
    const pagination=buildPaginationMeta(groups.length,page,pageSize);
    const start=(pagination.page-1)*pageSize;
    const pageGroups=groups.slice(start,start+pageSize);
    const ids=pageGroups.filter(g=>g.probeKey).map(g=>g.id);
    const samples=await crowdSources(prisma,ids.length?await prisma.externalAlert.findMany({where:{id:{in:ids}}}):[]);
    return respond({pagination,rows:pageGroups.map(g=>{
      const row=samples.get(g.id);
      return row?{...g,sourceIp:row.sourceIp,sourceBasis:row.sourceBasis,relay:row.relay}:g;
    })});
  }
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
  const requested=z.union([source,z.literal("auto")]).safeParse(params.get("provider"));
  const status=states.safeParse(params.get("status")||"pending");
  if(!requested.success||!status.success)return jsonError("请检查来源和状态");
  const [totals,stopped]=await Promise.all([
    prisma.externalAlert.groupBy({by:["provider"],where:{status:"pending"},_count:true}),
    // Live and offline engines may share a provider across multiple nodes.
    prisma.$queryRaw<{provider:string}[]>`
      SELECT provider FROM "EngineInstallation" GROUP BY provider
      HAVING bool_and(snapshot->>'running' IS NOT DISTINCT FROM 'false')`,
  ]);
  const pending=Object.fromEntries(totals.map(g=>[g.provider,g._count]));
  const cards=providers.filter(p=>pending[p]>0&&!stopped.some(row=>row.provider===p));
  const provider=requested.data==="auto"?cards[0]:requested.data;
  if(!provider)return respond({pending,cards,rows:[]});
  const {page,pageSize}=parsePaginationParams(params,{maxPageSize:50});
  const where={provider,status:status.data};
  const [feed,groups]=await Promise.all([
    prisma.alertFeed.findUnique({where:{provider}}),
    prisma.externalAlert.groupBy({by:["status"],where:{provider},_count:true}),
  ]);
  const counts=Object.fromEntries(groups.map(g=>[g.status,g._count]));
  const pagination=buildPaginationMeta(counts[status.data]??0,page,pageSize);
  const rows=await prisma.externalAlert.findMany({where,take:pageSize,skip:(pagination.page-1)*pageSize,
    orderBy:[{receivedAt:"desc"},{id:"desc"}],include:{fact:{select:{status:true,rule:{select:{code:true}},endpoint:{select:endpointSelect}}}}});
  const keys=rows.flatMap(r=>r.probeKey?[r.probeKey]:[]);
  const mutes=new Map(keys.length?(await prisma.probeMute.findMany({where:{key:{in:keys},until:{gt:new Date()}}})).map(m=>[m.key,m.until]):[]);
  const items=(await withCrowdSources(prisma,rows)).map(r=>({...r,mutedUntil:r.probeKey?mutes.get(r.probeKey):undefined}));
  return respond({rows:items,pagination,counts,pending,cards,feed:{enabled:!!feed?.tokenHash,revision:feed?.revision??0,lastPushAt:feed?.lastPushAt}});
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
    if(new URL(req.url).searchParams.get("metrics")==="1"){
      if(!installation||key!=="suricata"||!hash)return jsonError("仅实时引擎可上报统计",403);
      const text=await body(req,2048);
      let input:unknown;
      try{input=JSON.parse(text);}catch{return jsonError("统计格式错误");}
      const parsed=liveCounters.safeParse(input);
      if(!parsed.success)return jsonError("请检查实时引擎统计");
      const metrics=JSON.stringify({...parsed.data,receivedAt:new Date().toISOString()});
      const changed=await prisma.$executeRaw`
        UPDATE "EngineInstallation" SET snapshot=jsonb_set(snapshot,'{metrics}',${metrics}::jsonb)
        WHERE id=${installation} AND "tokenHash"=${hash} AND provider='suricata' AND engine='live'`;
      return changed?respond({ok:true}):jsonError("仅实时引擎可上报统计",403);
    }
    const refs=new Map<string,string>();
    const {rows,skipped}=parseAlerts(key,await body(req,2*1024*1024),hash?refs:undefined);
    const captures=await readCaptures(rows,refs);
    return respond(await prisma.$transaction(async tx=>{
      if(hash){
        const current=installation
          ?await tx.engineInstallation.updateMany({where:{id:installation,provider:key,tokenHash:hash},data:{lastPushAt:new Date()}})
          :await tx.alertFeed.updateMany({where:{provider:key,tokenHash:hash},data:{lastPushAt:new Date()}});
        if(!current.count)throw new AlertError("凭据已撤销",401);
      }
      await keepKnownPaths(tx,rows);
      const created=rows.length?await tx.externalAlert.createManyAndReturn({data:await prepareProbes(tx,rows),skipDuplicates:true}):[];
      const added=created.length;
      for(const alert of created){
        const row=captures.get(alert.id);
        if(!row||!alert.path)continue;
        const capture=await authorizedCapture(tx,row);
        if(!capture || (key==="crs" && alert.port && alert.port!==capture.port))continue;
        // ZAP reports an artificial HTTP URL from the filtered archive. Restore the actual listener.
        const local=key==="zap"?await tx.externalAlert.update({where:{id:alert.id},
          data:{port:capture.port||null,httpStatus:row.status}}):alert;
        const watch=utf8Collision(local,row) && !rows.some(other=>
          other.id!==alert.id && refs.get(other.id)===refs.get(alert.id));
        await linkExternal(tx,local,capture.endpointId,"系统",true,capture.visitId,{...capture,watch});
      }
      const result={added,duplicates:rows.length-added,skipped};
      await tx.auditLog.create({data:{actor,action:"external.import",targetType:"alert_feed",targetId:key,detailJson:result}});
      return result;
    },{timeout:10000}));
  }catch(e){return failed(e);}
}

const action=z.discriminatedUnion("action",[
  z.object({action:z.literal("rotate"),provider:source,revision:z.number().int().nonnegative()}).strict(),
  z.object({action:z.literal("revoke"),provider:source,revision:z.number().int().positive()}).strict(),
  z.object({action:z.literal("link"),id,endpointId:z.string().min(1).max(128)}).strict(),
  z.object({action:z.literal("mute"),id,hours:z.union([z.literal(0),z.literal(1),z.literal(24),z.literal(168)])}).strict(),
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
      if(cmd.action==="mute"){
        const {key,until}=await setProbeMute(tx,cmd.id,cmd.hours);
        await tx.auditLog.create({data:{...audit,targetType:"probe_group",targetId:key,
          detailJson:{hours:cmd.hours,until:until?.toISOString()??null,alertId:cmd.id}}});
        return {ok:true,until};
      }
      if(cmd.action==="link"){
        const alert=await tx.externalAlert.findUnique({where:{id:cmd.id,status:"pending"}});
        if(!alert)throw new AlertError("告警状态已变化，请刷新重试",409);
        return linkExternal(tx,alert,cmd.endpointId,auth.username);
      }
      const result=cmd.action==="dismiss"?await dismissExternal(tx,cmd.id,auth.username):undefined;
      if(cmd.action==="restore"){
        const row=await tx.externalAlert.findFirst({where:{id:cmd.id,status:"dismissed"}});
        if(!row)throw new AlertError("告警状态已变化，请刷新重试",409);
        const probe=row.provider==="crowdsec"&&row.ruleKey===probeRule;
        await tx.externalAlert.update({where:{id:row.id,status:"dismissed"},data:{status:probe&&!row.probeSignal?"observing":"pending"}});
      }
      await tx.auditLog.create({data:{...audit,targetType:"external_alert",targetId:cmd.id,detailJson:result}});
      return {ok:true,...result};
    },{isolationLevel:Prisma.TransactionIsolationLevel.Serializable}));
  }catch(e){return e instanceof SyntaxError?jsonError("请提交有效 JSON"):failed(e);}
}
