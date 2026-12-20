import type { Prisma, ProxyRoute } from "@prisma/client";
import { z } from "zod";
import { reportingConfig } from "./agent-reporting";
import { businessRule } from "./business";

const prefix=z.string().trim().max(512).regex(/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/);
const id=z.string().min(1).max(100);
export const proxyInput=z.discriminatedUnion("action",[
  z.object({action:z.literal("create"),enablePort:z.literal(true).optional(),businessId:id,agentId:id,host:z.string().trim().toLowerCase().max(253),
    port:z.number().int().min(1).max(65535),backendPrefix:z.union([z.literal("/"),prefix]),publicPrefix:prefix}).strict(),
  z.object({action:z.enum(["remove","approve","revoke"]),businessId:id,id}).strict(),
]);

export function under(path:string,base:string){
  return base==="/" || path===base || path.startsWith(base+"/");
}

export function covered(r:{host:string;publicPrefix:string},rules:unknown){
  return Array.isArray(rules) && rules.some(raw=>{
    const rule=businessRule.safeParse(raw).data;
    return rule?.host===r.host && !rule.port && rule.path && under(r.publicPrefix,rule.path);
  });
}

export function canApprove(r:Pick<ProxyRoute,"businessId">,policy:unknown,revision?:string){
  const config=reportingConfig(policy);
  return !!revision && config?.packets && config.revision===revision && config.businessIds.includes(r.businessId);
}

export async function activeRoutes(db:Prisma.TransactionClient,agentId:string,policy:unknown,revision?:string){
  const routes=await db.proxyRoute.findMany({where:{agentId},include:{business:{select:{rules:true}}}});
  return routes.filter(r=>covered(r,r.business.rules)).map(r=>({
    id:r.id,host:r.host,port:r.port,backendPrefix:r.backendPrefix,publicPrefix:r.publicPrefix,
    approved:!!(r.packetRevision && r.packetRevision===revision && canApprove(r,policy,revision)),
  }));
}
type Route=Awaited<ReturnType<typeof activeRoutes>>[number];
function safe(path:string){
  return /^\/[a-zA-Z0-9_./:{}-]*$/.test(path) && !path.includes("//") && !path.split("/").some(x=>x==="."||x==="..");
}

// The batch has already been authenticated and restricted to this Agent. Rewrite once, never recurse.
export function resolveProxyRoute(routes:Route[],host:string,port:number|undefined,path:string,raw:string){
  if(!port || !routes.length || !safe(path) || !safe(raw))return;
  const matches=routes.filter(r=>r.port===port && r.host===host && under(path,r.backendPrefix) && under(raw,r.backendPrefix));
  if(matches.length!==1)return;
  const r=matches[0];
  const publicPath=r.publicPrefix+(r.backendPrefix==="/"?path:path.slice(r.backendPrefix.length));
  if(publicPath.length>1024)return;
  return {publicPath,approved:r.approved,visit:{proxyRouteId:r.id,backendPath:path,backendPort:port}};
}
