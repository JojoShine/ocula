import {randomBytes} from "node:crypto";
import {z} from "zod";
import {requireAdminSession,jsonError} from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import {active,address,candidates,digest,eligible,guardBody,online,policy,protectedIP} from "@/lib/ip-guard";

const send=(body:unknown)=>Response.json(body,{headers:{"Cache-Control":"no-store"}});
const host=z.string().trim().toLowerCase().min(1).max(253);
const ip=z.string().trim().max(45).transform(address).pipe(z.string());
const command=z.discriminatedUnion("action",[
  z.object({action:z.literal("pair"),host}).strict(),
  z.object({action:z.literal("disconnect"),host}).strict(),
  z.object({action:z.literal("allow"),host,ip}).strict(),
  z.object({action:z.literal("remove"),host,ip,createdAt:z.string().datetime()}).strict(),
  z.object({action:z.literal("block"),host,ip,mode:z.enum(["nginx","both"]),
    minutes:z.union([z.literal(15),z.literal(60),z.literal(1440)])}).strict(),
]);

export async function GET(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const now=new Date();
  const [sites,sources]=await Promise.all([
    prisma.guardSite.findMany({select:{host:true,lastSync:true,applied:true,firewall:true,
      entries:{where:active(now),orderBy:{createdAt:"desc"}}},orderBy:{host:"asc"}}),
    candidates(prisma,now),
  ]);
  return send({sources,sites:sites.map(({applied,...site})=>({...site,online:online(site.lastSync,now),
    synced:applied===policy(site.entries,now).revision}))});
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
    const site=await tx.guardSite.findUnique({where:{host}});
    const audit={actor,action:"guard."+cmd.action,targetType:"guard_site",targetId:host};
    if(cmd.action==="pair"){
      if(!await tx.asset.findFirst({where:{host,...eligible},select:{id:true}}))return jsonError("请输入资产清单中未排除的外网站点");
      const token="ocula_guard_"+randomBytes(32).toString("hex");
      const data={tokenHash:digest(token),applied:null,lastSync:null,firewall:false};
      await tx.guardSite.upsert({where:{host},create:{host,...data},update:data});
      await tx.auditLog.create({data:{...audit,detailJson:{rotated:!!site}}});
      return send({token});
    }
    if(!site)return jsonError("请先接入站点",409);
    if(cmd.action==="disconnect"){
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
      if(cmd.action==="block"){
        if(entry?.mode==="allow"||protectedIP(ip)||ip===host)return jsonError("受保护的地址不能封禁",409);
        if(!online(site.lastSync,now))return jsonError("入口未连接，暂不能下发封禁",409);
        const [source]=await candidates(tx,now,{host,ip});
        if(!source)return jsonError("当前已不满足高频 SQL 注入阈值",409);
        if(cmd.mode==="both"&&(!site.firewall||!source.direct))return jsonError("防火墙仅支持已启用的专用入口和直连来源",409);
        hits=source.hits;
      }
      await tx.guardEntry.deleteMany({where:{host,until:{lte:now}}});
      if(!await tx.guardEntry.findUnique({where})&&await tx.guardEntry.count({where:{host}})>=500)
        return jsonError("单站最多 500 条策略，请先清理",409);
      const data={actor,createdAt:now,mode:cmd.action==="allow"?"allow":cmd.mode,
        until:cmd.action==="allow"?null:new Date(+now+cmd.minutes*60000)};
      await tx.guardEntry.upsert({where,create:{host,ip,...data},update:data});
    }
    await tx.auditLog.create({data:{...audit,detailJson:{ip,previous:entry?.mode??null,
      ...(cmd.action==="block"&&{minutes:cmd.minutes,mode:cmd.mode,hits})}}});
    return send({ok:true});
  });
}
