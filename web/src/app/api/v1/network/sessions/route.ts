import { requireReadSession, jsonError } from "@/lib/api-auth";
import prisma from "@/lib/prisma";
import { activeMarks,peerInfo } from "@/lib/traffic-marks";
import { flowRow,associationHints,egressSubject } from "@/lib/flow-window";
import { sessionHost,sessionProfiles } from "@/lib/session-host";
import { sessionPage,sessionZones,sessionSorts,type SessionRow } from "@/lib/network-sessions";
import { z } from "zod";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const query=z.object({annotate:z.literal("1").optional(),agentId:z.string().min(1).max(128),hours:z.enum(["1","24","168"]),
    sort:z.enum(sessionSorts).default("total"),order:z.enum(["asc","desc"]).default("desc"),
    zone:z.enum(sessionZones).default("all"),businessId:z.string().max(128).default(""),
    process:z.string().trim().max(32).default(""),domain:z.string().trim().max(253).default(""),
    end:z.coerce.number().int().min(Date.now()-86400000).max(Date.now()+60000),
    page:z.coerce.number().int().min(1).max(100).default(1),index:z.coerce.number().int().min(0).max(20000),
  }).safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if (!query) return jsonError("请刷新后选择会话时段",400);
  const {agentId,hours,end,index}=query;
  const window=await prisma.flowWindow.findFirst({
    where:{agentId,agent:{status:"active",mode:"unified"},at:{
      gt:new Date(Math.max(Date.now()-7*86400000,end-Number(hours)*3600000)),lte:new Date(end)}},
    orderBy:[{at:"desc"},{batchId:"asc"}],skip:index,
    select:{batchId:true,start:true,at:true,rows:true,omitted:true},
  });
  if(window && Array.isArray(window.rows)){
    if(!query.annotate){
      const {start,at,omitted}=window;
      const total=window.rows.length;
      const rules=await activeMarks(prisma,agentId);
      const rows=window.rows.slice((query.page-1)*50,query.page*50).map(row=>{
        const r=flowRow.parse(row);
        return peerInfo(rules,{...r,agentId,port:r.remotePort,at}).internal?{...r,internal:true}:r;
      });
      return Response.json({window:{start,at,omitted,rows,total}},{headers:{"Cache-Control":"private, no-store"}});
    }
    const [rules,prior,node,risks,businesses]=await Promise.all([activeMarks(prisma,agentId),
      prisma.flowWindow.findMany({where:{agentId,at:{gte:new Date(+window.at-180000),lt:window.at}},take:2,orderBy:{at:"desc"},select:{rows:true}}),
      prisma.agentNode.findUnique({where:{id:agentId},select:{flowDNS:true,flowProcess:true}}),
      prisma.observationRisk.findMany({where:{agentId,kind:"egress",status:{in:["confirmed","open"]},
        firstAt:{lte:window.at},lastAt:{gte:window.start}},select:{subject:true,firstAt:true,lastAt:true,status:true}}),
      prisma.businessSystem.findMany({select:{id:true,name:true},orderBy:{name:"asc"}})]);
    const names=new Map(businesses.map(b=>[b.id,b.name]));
    const byPeer=new Map<string,typeof risks>();
    for(const risk of risks){
      const group=byPeer.get(risk.subject)??[];
      group.push(risk);
      byPeer.set(risk.subject,group);
    }
    const all=flowRow.array().parse(window.rows);
    const host=sessionHost(agentId,new Set(all.map(r=>r.local)));
    const hints=associationHints(prior.flatMap(p=>flowRow.array().parse(p.rows)),all);
    // Session marks refer to the original batch offset, independent of the displayed order.
    const rows=all.map((r,i):SessionRow=>{
      const session=window.batchId+":"+i;
      const hint=hints[i];
      const info=peerInfo(rules,{...r,agentId,at:window.at,port:r.remotePort,session});
      let risk:SessionRow["risk"]=info.mark?.trust==="watch"?"watch":undefined;
      if(!host.isSelf(r.remote)&&(r.direction==="out"||r.direction==="udp_out")&&r.first&&r.last){
        for(const signal of byPeer.get(egressSubject(r))??[]){
          if(+signal.firstAt>r.last||+signal.lastAt<r.first)continue;
          if(signal.status==="confirmed"){risk="confirmed";break;}
          risk="open";
        }
      }
      return {...r,session,...info,risk,self:host.isSelf(r.remote),publicIp:host.aliases.get(r.local),business:names.get(info.mark?.businessId??""),
        ...(node?.flowDNS&&{domainHint:hint.domainHint,shared:hint.shared}),
        ...(node?.flowProcess&&{processHint:hint.processHint})};
    });
    const page=sessionPage(rows,query);
    // A configured listener identifies a possible service entry, never a host IP alias.
    const ports=[...new Set(page.rows.filter(r=>r.direction==="in"&&r.protocol==="TCP").map(r=>r.localPort))];
    const [profiles,entries]=await Promise.all([sessionProfiles(page.rows),ports.length?
      prisma.$queryRaw<{port:number;host:string}[]>`
        SELECT (n->>'port')::int AS port,min(a.host) AS host FROM "ApiRouteMap" m
        JOIN "Asset" a ON a.id=m."assetId" CROSS JOIN LATERAL jsonb_array_elements(m.nodes) n
        WHERE n->>'agentId'=${agentId} AND (n->>'port')::int=ANY(${ports}::int[]) AND NOT a."inventoryExcluded"
        GROUP BY 1 HAVING count(DISTINCT a.host)=1`:[]]);
    const listeners=Object.fromEntries(entries.map(e=>[e.port,e.host]));
    return Response.json({window:{...window,...page,profiles,listeners,businesses}},{headers:{"Cache-Control":"private, no-store"}});
  }
  return Response.json({window},{headers:{"Cache-Control":"private, no-store"}});
}
