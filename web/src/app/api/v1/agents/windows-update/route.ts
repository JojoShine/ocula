import {z} from "zod";
import {jsonError,parseJsonBody,requireAdminSession,requireAgentAuth} from "@/lib/api-auth";
import {windowsUpdatePackage} from "@/lib/windows-package";
import {versionState,windowsRelease} from "@/lib/agent-management";
import prisma from "@/lib/prisma";

const target=z.object({id:z.string().min(1).max(128),version:z.string().regex(/^win-\d+\.\d+\.\d+$/),
  mode:z.literal("unified"),status:z.literal("active"),statsJson:z.object({platform:z.literal("windows")})});
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const order=z.object({from:z.string(),to:z.string(),sha256:digest});
const headers={"Cache-Control":"private, no-store"};

export async function GET(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const pkg=await windowsUpdatePackage();
  if(!pkg)return jsonError("Windows ZIP 未就绪或校验失败",409);
  return Response.json({version:windowsRelease,sha256:pkg.info.sha256},{headers});
}

// The local administrator independently pins the ZIP. An order only authorizes
// delivery of that specific package to the existing node for ten minutes.
export async function PATCH(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const input=z.object({id:target.shape.id,sha256:digest}).strict().safeParse(body.data).data;
  if(!input)return jsonError("请确认节点和更新包");
  const node=target.safeParse(await prisma.agentNode.findUnique({where:{id:input.id},select:{
    id:true,status:true,mode:true,version:true,statsJson:true}})).data;
  if(!node||versionState(node.version.slice(4),windowsRelease)!=="可升级")return jsonError("请选择可升级的 Windows 节点",409);
  const pkg=await windowsUpdatePackage();
  if(pkg?.info.sha256!==input.sha256)return jsonError("更新包已变更，请重新核对",409);
  await prisma.auditLog.create({data:{actor:auth.username,action:"agent.windows_update",targetType:"agent",targetId:node.id,
    detailJson:{from:node.version,to:windowsRelease,sha256:input.sha256}}});
  return Response.json({ok:true},{headers});
}

export async function POST(req:Request){
  const auth=await requireAgentAuth(req);
  if(!auth.ok)return auth.response;
  const node=target.safeParse(auth.agent).data;
  if(!node)return jsonError("Windows 节点未授权",403);
  const pin=digest.safeParse(req.headers.get("x-ocula-sha256")).data;
  if(!pin)return jsonError("缺少本机批准的摘要");
  const request=await prisma.auditLog.findFirst({where:{targetType:"agent",targetId:node.id,action:"agent.windows_update",
    createdAt:{gt:new Date(Date.now()-600000)}},orderBy:[{createdAt:"desc"},{id:"desc"}],select:{detailJson:true}});
  const approved=order.safeParse(request?.detailJson).data;
  if(!approved||approved.from!==node.version||approved.to!==windowsRelease||approved.sha256!==pin||
    versionState(node.version.slice(4),windowsRelease)!=="可升级")return new Response(null,{status:204,headers});
  const pkg=await windowsUpdatePackage();
  if(pkg?.info.sha256!==pin)return jsonError("更新包校验失败",409);
  return new Response(new Uint8Array(pkg.bytes),{headers:{...headers,"Content-Type":"application/zip","X-Content-Type-Options":"nosniff"}});
}
