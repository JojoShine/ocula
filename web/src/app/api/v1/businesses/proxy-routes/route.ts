import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { reportingOptions,reportingPolicy } from "@/lib/agent-reporting";
import { changePort,portState } from "@/lib/agent-ports";
import { assignEndpoint,businessRule } from "@/lib/business";
import { businessEndpoints } from "@/lib/business-traffic";
import { canApprove, covered, proxyInput, under } from "@/lib/proxy-routes";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const businessId=new URL(req.url).searchParams.get("businessId")??"";
  const business=await prisma.businessSystem.findUnique({where:{id:businessId},select:{rules:true,proxyRoutes:{orderBy:{createdAt:"asc"}}}});
  if(!business)return jsonError("业务系统不存在",404);
  const [nodes,systems,endpoints]=await Promise.all([
    prisma.agentNode.findMany({where:{mode:"unified",status:"active"},
      select:{id:true,name:true,version:true,statsJson:true,collectionPolicy:true,lastHeartbeatAt:true}}),
    prisma.businessSystem.findMany({select:{id:true,name:true,rules:true},orderBy:{id:"asc"}}),
    businessEndpoints(prisma),
  ]);
  const catalog=reportingOptions(systems);
  const agents=await Promise.all(nodes.map(async n=>{
    const state=portState(n);
    const policy=await reportingPolicy(prisma,n.collectionPolicy,catalog);
    const allowed=!!policy?.packets && canApprove({businessId},n.collectionPolicy,policy.revision);
    return {id:n.id,name:n.name,version:n.version,...state,allowed,revision:allowed?policy?.revision:undefined};
  }));
  const rules=systems.map(s=>({id:s.id,rules:z.array(businessRule).safeParse(s.rules).data??[]}));
  const ids=endpoints.filter(e=>assignEndpoint(e,rules).id===businessId).map(e=>e.id);
  const now=new Date();
  const counts=await prisma.$queryRaw<{id:string|null;hits:number;checks:number;samples:number}[]>`
    SELECT v."proxyRouteId" id,count(*)::int hits,count(v."passwordCheck")::int checks,
      count(*) FILTER(WHERE EXISTS (SELECT FROM "EndpointSample" s WHERE s."visitId"=v.id
        AND s.ciphertext IS NOT NULL AND s."expiresAt"> ${now}))::int samples
    FROM "ApiVisit" v WHERE v."occurredAt">=${new Date(+now-86400000)}
      AND (v."proxyRouteId"=ANY(${business.proxyRoutes.map(r=>r.id)}::text[])
        OR (v."proxyRouteId" IS NULL AND v."endpointId"=ANY(${ids}::text[])))
    GROUP BY v."proxyRouteId"`;
  const metrics=(id:string|null)=>{const row=counts.find(r=>r.id===id);
    return {hits:row?.hits??0,checks:row?.checks??0,samples:row?.samples??0};};
  const allRoutes=business.proxyRoutes.map(r=>{
    const agent=agents.find(a=>a.id===r.agentId);
    const active=!!agent && covered(r,business.rules) && agent.ports.includes(r.port);
    const {packetRevision,...route}=r;
    return {...route,active,pending:!!agent?.pending.includes(r.port),allowed:active && agent?.allowed,
      approved:!!packetRevision && agent?.revision===packetRevision,...metrics(r.id)};
  });
  const searchParams=new URL(req.url).searchParams;
  if(!searchParams.has("page")){
    return Response.json({agents:agents.map(({revision:_,...a})=>a),routes:allRoutes,direct:metrics(null)},{headers:{"Cache-Control":"no-store"}});
  }
  const {page,pageSize}=parsePaginationParams(searchParams,{defaultPageSize:10,maxPageSize:50});
  const pagination=buildPaginationMeta(allRoutes.length,page,pageSize);
  const routes=allRoutes.slice((pagination.page-1)*pagination.pageSize,pagination.page*pagination.pageSize);
  return Response.json({agents:agents.map(({revision:_,...a})=>a),routes,pagination,direct:metrics(null)},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json"))
    return jsonError("请从管理控制台操作。",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const data=proxyInput.safeParse(body.data).data;
  if(!data)return jsonError("请选择节点和端口，路径须以 / 开头，各段仅支持字母、数字、下划线和短横线。",400);
  return prisma.$transaction(async tx=>{
    const {businessId,action}=data;
    let id:string;
    if(data.action==="create"){
      const {action:_,enablePort,...route}=data;
      // Serialize overlap checks across businesses on the same Agent.
      await tx.$queryRaw`SELECT id FROM "AgentNode" WHERE id=${data.agentId} FOR UPDATE`;
      const agent=await tx.agentNode.findUnique({where:{id:data.agentId},select:{id:true,mode:true,status:true,statsJson:true,collectionPolicy:true,lastHeartbeatAt:true}});
      if(agent?.mode!=="unified" || agent.status!=="active" || (!enablePort && !portState(agent).ports.includes(data.port)))
        return jsonError("请选择统一 Agent 当前采集的端口",400);
      const business=await tx.businessSystem.findUnique({where:{id:businessId},select:{rules:true}});
      if(!covered(route,business?.rules))return jsonError("入口必须位于本系统已有的域名和路径规则内，暂不支持指定入口端口。",400);
      const others=await tx.proxyRoute.findMany({where:{agentId:route.agentId},select:{host:true,port:true,backendPrefix:true}});
      if(others.length>=128 || others.some(r=>r.host===route.host && r.port===route.port &&
        (under(route.backendPrefix,r.backendPrefix)||under(r.backendPrefix,route.backendPrefix))))
        return jsonError("该节点的后端路径与已有映射重叠，或已达到 128 条上限。",409);
      if(enablePort){
        const error=await changePort(tx,agent,data.port,true,auth.username);
        if(error)return jsonError(error,409);
      }
      id=(await tx.proxyRoute.create({data:route})).id;
    }else{
      id=data.id;
      await tx.$queryRaw`SELECT id FROM "ProxyRoute" WHERE id=${id} FOR UPDATE`;
      const r=await tx.proxyRoute.findFirst({where:{id,businessId},include:{
        business:{select:{rules:true}},agent:{select:{id:true,mode:true,status:true,statsJson:true,collectionPolicy:true,lastHeartbeatAt:true}}}});
      if(!r)return jsonError("映射不存在",404);
      if(action==="remove")await tx.proxyRoute.delete({where:{id}});
      else if(action==="revoke")await tx.proxyRoute.update({where:{id},data:{packetRevision:null}});
      else{
        const a=r.agent;
        const policy=await reportingPolicy(tx,a.collectionPolicy);
        if(a.mode!=="unified" || a.status!=="active" || !portState(a).ports.includes(r.port) || portState(a).pending.includes(r.port) ||
          !covered(r,r.business.rules) || !policy?.packets || !canApprove(r,a.collectionPolicy,policy.revision))
          return jsonError("请先核对采集端口和本业务的报文授权。",409);
        await tx.proxyRoute.update({where:{id},data:{packetRevision:policy.revision}});
      }
    }
    await tx.auditLog.create({data:{actor:auth.username,action:"proxyRoute."+action,targetType:"proxyRoute",targetId:id,detailJson:data}});
    return Response.json({id});
  });
}
