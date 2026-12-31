import {randomBytes} from "node:crypto";
import {z} from "zod";
import {requireAdminSession, requireReadSession,jsonError} from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import {active,address,candidates,digest,eligible,guardBody,localEntry,online,policyReceipts,protectedIP} from "@/lib/ip-guard";
import {buildPaginationMeta} from "@/lib/pagination";

const send=(body:unknown)=>Response.json(body,{headers:{"Cache-Control":"no-store"}});
const host=z.string().trim().toLowerCase().min(1).max(253);
const ip=z.string().trim().max(45).transform(address).pipe(z.string());
const markTarget=(host:string,ip:string)=>({targetType:"guard_mark",targetId:JSON.stringify([host,ip])});
const recentFirst=[{createdAt:"desc"},{id:"desc"}] as const;
const agentId=z.string().min(1).max(128);
const unified={mode:"unified",status:"active"};
const bindings={select:{agentId:true,lastSync:true,applied:true,nginxApplied:true,firewall:true,firewallIssue:true,
  agent:{select:{name:true,mode:true,status:true,version:true}}}} as const;
type Binding={agent:{mode:string;status:string};lastSync:Date|null;firewall:boolean};
function ready(b:Binding,now:Date){
  return b.agent.mode===unified.mode&&b.agent.status===unified.status&&online(b.lastSync,now);
}
const command=z.discriminatedUnion("action",[
  z.object({action:z.literal("mark"),host,ip,blocked:z.boolean(),previousId:z.string().min(1).max(128).nullable(),
    note:z.string().trim().max(240)}).strict(),
  z.object({action:z.literal("bind"),host,agentId}).strict(),
  z.object({action:z.literal("unbind"),host,agentId}).strict(),
  z.object({action:z.literal("pair"),host}).strict(),
  z.object({action:z.literal("disconnect"),host}).strict(),
  z.object({action:z.literal("allow"),host,ip}).strict(),
  z.object({action:z.literal("remove"),host,ip,createdAt:z.string().datetime()}).strict(),
  z.object({action:z.literal("block"),host,ip,mode:z.enum(["nginx","both"]),
    minutes:z.union([z.literal(15),z.literal(60),z.literal(1440)])}).strict(),
  z.object({action:z.literal("manualBlock"),host,ip,mode:z.enum(["nginx","both"]),
    minutes:z.union([z.literal(15),z.literal(60),z.literal(1440),z.literal(10080)]),
    ifAbsent:z.literal(true).optional(),reason:z.string().trim().min(1).max(240)}).strict(),
]);

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const now=new Date();
  const params=new URL(req.url).searchParams;
  if(params.has("historyIp")){
    if(!auth.isAdmin)return jsonError("仅管理员可查看封禁标记",403);
    const name=host.safeParse(params.get("host")).data,source=ip.safeParse(params.get("historyIp")).data;
    if(!name||!source)return jsonError("请检查站点和来源 IP");
    const history=await prisma.auditLog.findMany({where:markTarget(name,source),orderBy:[...recentFirst],take:20,
      select:{id:true,actor:true,createdAt:true,detailJson:true}});
    return send({history});
  }
  const sitesOnly=params.get("sitesOnly")==="1";
  const paged=!sitesOnly&&(params.has("sourcePage")||params.has("entryPage"));
  const selectedSite=(params.get("site")??"").trim().toLowerCase();
  const parseNum=(raw:string|null,def:number,max:number)=>{
    const n=Number(raw);
    return Number.isFinite(n)&&n>=1?Math.min(max,Math.trunc(n)):def;
  };
  const [sites,allSources,agents]=await Promise.all([
    prisma.guardSite.findMany({select:{host:true,lastSync:true,applied:true,firewall:true,bindings,
      entries:{where:active(now),orderBy:{createdAt:"desc"}}},orderBy:{host:"asc"}}),
    sitesOnly?[]:candidates(prisma,now),
    sitesOnly?[]:prisma.agentNode.findMany({where:unified,select:{id:true,name:true,version:true},orderBy:{name:"asc"}}),
  ]);
  const sourcePage=parseNum(params.get("sourcePage"),1,100000);
  const sourcePageSize=parseNum(params.get("sourcePageSize"),10,50);
  const entryPage=parseNum(params.get("entryPage"),1,100000);
  const entryPageSize=parseNum(params.get("entryPageSize"),10,50);
  const sourcePagination=paged?buildPaginationMeta(allSources.length,sourcePage,sourcePageSize):undefined;
  const sources=sourcePagination
    ?allSources.slice((sourcePagination.page-1)*sourcePagination.pageSize,sourcePagination.page*sourcePagination.pageSize)
    :allSources;
  const mappedSites=sites.map(({applied,bindings,...site})=>{
    const {current:{revision},lookup}=policyReceipts(site.entries,now);
    const receipts=(bindings.length?bindings:[{applied,nginxApplied:null}]).map(b=>{
      const full=lookup(b.applied);
      const nginx=full??lookup(b.nginxApplied);
      return {full:full&&new Set(full.map(e=>e.ip)),nginx:nginx&&new Set(nginx.map(e=>e.ip))};
    });
    const nodes=bindings.map(b=>({id:b.agentId,windows:b.agent.version?.startsWith("win-")??false,name:b.agent.name,lastSync:b.lastSync,
      online:ready(b,now),firewall:b.firewall,firewallIssue:b.firewallIssue,
      nginxSynced:b.nginxApplied===revision||b.applied===revision,synced:b.applied===revision}));
    const entryCount=site.entries.length;
    const isTarget=!paged||site.host===selectedSite;
    const entryPagination=paged&&site.host===selectedSite
      ?buildPaginationMeta(entryCount,entryPage,entryPageSize):undefined;
    const entries=entryPagination
      ?site.entries.slice((entryPagination.page-1)*entryPagination.pageSize,entryPagination.page*entryPagination.pageSize)
      :isTarget?site.entries:[];
    const base={...site,entries:entries.map(e=>({...e,
      synced:receipts.every(r=>!!r.full?.has(e.ip)),
      nginxSynced:receipts.every(r=>!!r.nginx?.has(e.ip)),
    })),entryCount,...(entryPagination&&{entryPagination}),
      canAppend:receipts.every(r=>!!r.full),canAppendNginx:receipts.every(r=>!!r.nginx)};
    if(!nodes.length)return {...base,nodes,online:online(site.lastSync,now),synced:applied===revision};
    return {...base,nodes,windows:nodes.some(n=>n.windows),online:nodes.every(n=>n.online),synced:nodes.every(n=>n.synced),
      nginxSynced:nodes.every(n=>n.nginxSynced),firewall:nodes.every(n=>n.firewall)};
  });
  if(sitesOnly){
    const marks=auth.isAdmin?await prisma.$queryRaw`
      SELECT DISTINCT ON ("targetId") "detailJson"->>'host' AS host, "detailJson"->>'ip' AS ip,
        ("detailJson"->>'blocked')::boolean AS blocked
      FROM "AuditLog" WHERE "targetType"='guard_mark'
      ORDER BY "targetId","createdAt" DESC,id DESC`:[];
    return send({sites:mappedSites,marks});
  }
  return send({sources,agents,sites:mappedSites,...(sourcePagination&&{sourcePagination})});
}

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const cmd=command.safeParse(await guardBody(req)).data;
  if(!cmd)return jsonError("请检查站点、单个 IP 地址及封禁时长");
  const {host}=cmd;
  const actor=auth.username;
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(183589,hashtext(${host}))`;
    const now=new Date();
    const site=await tx.guardSite.findUnique({where:{host},include:{bindings}});
    if(cmd.action==="mark"){
      if(site)return jsonError("该站点已接入，请核对入口回执",409);
      const {ip,blocked,note}=cmd;
      if(protectedIP(ip)||localEntry(ip)||address(host)===ip)return jsonError("受保护的地址不能标记封禁");
      const target=markTarget(host,ip);
      const last=await tx.auditLog.findFirst({where:target,orderBy:[...recentFirst],select:{id:true,detailJson:true}});
      const previous=last?(last.detailJson as {blocked:boolean}).blocked:null;
      if((last?.id??null)!==cmd.previousId||previous===blocked)return jsonError("标记已变化或状态相同，请重新打开核对",409);
      await tx.auditLog.create({data:{...target,actor,action:"guard.mark",createdAt:now,detailJson:{host,ip,blocked,previous,note}}});
      return send({ok:true});
    }
    const audit={actor,action:"guard."+cmd.action,targetType:"guard_site",targetId:host};
    if(cmd.action==="bind"){
      if(!await tx.agentNode.findFirst({where:{id:cmd.agentId,...unified},select:{id:true}}))
        return jsonError("请选择有效的统一 Agent",409);
      if(!await tx.asset.findFirst({where:{host,...eligible},select:{id:true}}))
        return jsonError("请输入资产清单中未排除的外网站点");
      if(site?.bindings.some(b=>b.agentId===cmd.agentId))return jsonError("节点已授权",409);
      if(await tx.guardEntry.count({where:{host,until:{gt:now}}}))return jsonError("请先解除该站点的封禁再添加节点",409);
      // Retire the legacy bearer permanently, even if the last node is later detached.
      const data={tokenHash:randomBytes(32).toString("hex"),lastSync:null,applied:null,firewall:false};
      await tx.guardSite.upsert({where:{host},create:{host,...data},update:data});
      await tx.guardBinding.create({data:{host,agentId:cmd.agentId}});
      await tx.auditLog.create({data:{...audit,detailJson:{agentId:cmd.agentId}}});
      return send({ok:true});
    }
    if(cmd.action==="unbind"){
      const removed=await tx.guardBinding.deleteMany({where:{host,agentId:cmd.agentId}});
      if(!removed.count)return jsonError("节点授权已变化",409);
      await tx.auditLog.create({data:{...audit,detailJson:{agentId:cmd.agentId}}});
      return send({ok:true});
    }
    if(cmd.action==="pair"){
      if(site?.bindings.length)return jsonError("该站点由统一 Agent 管理",409);
      if(!await tx.asset.findFirst({where:{host,...eligible},select:{id:true}}))return jsonError("请输入资产清单中未排除的外网站点");
      const token="ocula_guard_"+randomBytes(32).toString("hex");
      const data={tokenHash:digest(token),applied:null,lastSync:null,firewall:false};
      await tx.guardSite.upsert({where:{host},create:{host,...data},update:data});
      await tx.auditLog.create({data:{...audit,detailJson:{rotated:!!site}}});
      return send({token});
    }
    if(!site)return jsonError("请先接入站点",409);
    if(cmd.action==="disconnect"){
      if(site.bindings.length)return jsonError("请先撤销节点授权",409);
      if(await tx.guardEntry.count({where:{host,...active(now)}}))return jsonError("请先清空封禁和白名单",409);
      await tx.guardSite.delete({where:{host}});
      await tx.auditLog.create({data:audit});
      return send({ok:true});
    }
    const {ip}=cmd;
    const where={host_ip:{host,ip}};
    const entry=await tx.guardEntry.findUnique({where});
    let hits=0;
    if(cmd.action==="remove"){
      if(!entry||entry.createdAt.toISOString()!==cmd.createdAt)return jsonError("策略已变化，请刷新",409);
      await tx.guardEntry.delete({where});
    }else{
      if(cmd.action==="block"||cmd.action==="manualBlock"){
        if(cmd.action==="manualBlock"&&cmd.ifAbsent&&entry&&(!entry.until||entry.until>now))
          return jsonError("该 IP 已有生效策略，请重新打开核对",409);
        if(entry?.mode==="allow"||protectedIP(ip)||localEntry(ip)||ip===host)return jsonError("受保护的地址不能封禁",409);
        if(site.bindings.length?!site.bindings.every(b=>ready(b,now)):!online(site.lastSync,now))
          return jsonError("请确认全部入口均已连接",409);
        if(cmd.mode==="nginx"&&site.bindings.some(b=>b.agent.version?.startsWith("win-")))return jsonError("Windows 入口仅支持已授权的专用端口防火墙",409);
        if(site.bindings.length){
          const entries=await tx.guardEntry.findMany({where:{host,...active(now)}});
          const {current:{revision},lookup}=policyReceipts(entries,now);
          const append=!entry||!!entry.until&&entry.until<=now;
          const verified=(value:string|null)=>value===revision||append&&!!lookup(value);
          if(site.bindings.some(b=>!verified(b.applied)&&(cmd.mode==="both"||!verified(b.nginxApplied))))
            return jsonError("请等待所有节点确认当前策略",409);
        }
        const firewall=site.bindings.length?site.bindings.every(b=>b.firewall):site.firewall;
        if(cmd.action==="block"){
          const [source]=await candidates(tx,now,{host,ip});
          if(!source)return jsonError("当前已不满足高频 SQL 注入阈值",409);
          if(cmd.mode==="both"&&(!firewall||!source.direct))return jsonError("防火墙仅支持已启用的专用入口和直连来源",409);
          hits=source.hits;
        }else if(cmd.mode==="both"&&!firewall){
          return jsonError("当前站点未启用防火墙封禁，请先使用仅 Nginx 模式",409);
        }
      }
      await tx.guardEntry.deleteMany({where:{host,until:{lte:now}}});
      if(!await tx.guardEntry.findUnique({where})&&await tx.guardEntry.count({where:{host}})>=500)
        return jsonError("单站最多 500 条策略，请先清理",409);
      const data={actor,createdAt:now,mode:cmd.action==="allow"?"allow":cmd.mode,
        until:cmd.action==="allow"?null:new Date(+now+cmd.minutes*60000)};
      await tx.guardEntry.upsert({where,create:{host,ip,...data},update:data});
    }
    await tx.auditLog.create({data:{...audit,detailJson:{ip,previous:entry?.mode??null,
      ...(cmd.action==="block"&&{minutes:cmd.minutes,mode:cmd.mode,hits,source:"threshold"}),
      ...(cmd.action==="manualBlock"&&{minutes:cmd.minutes,mode:cmd.mode,reason:cmd.reason,source:"manual"})}}});
    return send({ok:true});
  });
}
