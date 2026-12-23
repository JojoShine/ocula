import { isIP } from "node:net";
import { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { freshHost } from "./host-metrics";
import { diagnostic } from "./ssh-diagnostic";
import { hostBatch, type InventoryItem } from "./host-inventory";

// Only the IP itself or the standard IP-based Agent display name identifies a machine.
function agentAddress(name:string) {
  return name.trim().match(/^((?:\d{1,3}\.){3}\d{1,3})(?:\s*·\s*统一 Agent)?$/)?.[1];
}

export async function hostInventory(db:Prisma.TransactionClient=prisma) {
  const [ssh,agents,pending]=await Promise.all([
    db.sshDevice.findMany({select:{id:true,name:true,hostTags:true,host:true,port:true,lastError:true,paused:true,sampledAt:true},orderBy:{port:"asc"}}),
    db.$queryRaw<{id:string;name:string;hostTags:string[];interfaceIp:string|null;lastHeartbeatAt:Date|null;received:unknown}[]>`
      SELECT id,name,"hostTags","lastHeartbeatAt","statsJson"->'hostReceivedAt' AS received,
        "statsJson"->'host'->>'interfaceIp' AS "interfaceIp" FROM "AgentNode"
      WHERE status='active' AND jsonb_typeof("statsJson"->'host'->'values')='object'`,
    db.pendingHost.findMany(),
  ]);
  const items=new Map<string,InventoryItem>();
  function add(key:string,host:string,name:string,source:InventoryItem["sources"][number]){
    const item:InventoryItem=items.get(key)??{host,name,sources:[]};
    item.sources.push(source);
    items.set(key,item);
  }
  const now=Date.now();
  for(const d of ssh) add(d.host,d.host,d.name,{id:"ssh-"+d.id,hostTags:d.hostTags,label:"SSH · "+d.port,lastError:d.lastError??undefined,
    status:d.lastError?"连接异常":d.paused?"已暂停":freshHost(+d.sampledAt,now)?"监控正常":"连接异常"});
  for(const a of agents){
    const ip=agentAddress(a.name);
    const address=a.interfaceIp && isIP(a.interfaceIp) && a.interfaceIp!==ip?a.interfaceIp:undefined;
    add(ip??"agent:"+a.id,ip??"",a.name,{id:"agent-"+a.id,hostTags:a.hostTags,address,label:"Agent",
      status:a.lastHeartbeatAt && now-Number(a.lastHeartbeatAt)<=120000 && freshHost(a.received,now)?"监控正常":"连接异常"});
  }
  for(const p of pending) if(!items.has(p.host)) items.set(p.host,{name:p.name,host:p.host,pending:p,sources:[]});
  return items;
}

export async function registerHosts(batch:unknown,actor:string) {
  const entries=hostBatch.parse(batch);
  return prisma.$transaction(async tx=>{
    const known=await hostInventory(tx);
    const data=entries.filter(e=>!known.has(e.host));
    const added=data.length?(await tx.pendingHost.createMany({data,skipDuplicates:true})).count:0;
    const result={added,skipped:entries.length-added};
    await tx.auditLog.create({data:{actor,action:"device.register",targetType:"pendingHost",targetId:"batch",detailJson:result}});
    return result;
  });
}


// One lookup for the whole inventory. Reading a fingerprint does not resolve a failed login.
export async function inventoryWithDiagnostics(){
  const items=Array.from((await hostInventory()).values());
  const byId=new Map<string,InventoryItem>();
  for(const item of items){
    if(item.pending) byId.set(item.pending.id,item);
    for(const source of item.sources) if(source.id.startsWith("ssh-")) byId.set(source.id.slice(4),item);
  }
  if(!byId.size) return items;
  const latest=await prisma.$queryRaw<{targetId:string;createdAt:Date;detailJson:Prisma.JsonValue}[]>`
    SELECT DISTINCT ON ("targetId") "targetId", "createdAt", "detailJson"
    FROM "AuditLog"
    WHERE "targetType"='sshDevice' AND "targetId"=ANY(${Array.from(byId.keys())}::text[])
      AND (action='device.save' OR (action='device.fingerprint' AND "detailJson"->>'status'='failed'))
    ORDER BY "targetId", "createdAt" DESC,id DESC`;
  for(const row of latest){
    const item=byId.get(row.targetId);
    const parsed=diagnostic.safeParse(row.detailJson);
    const at=row.createdAt.toISOString();
    if(item && parsed.success && (!item.lastFailure || item.lastFailure.at<at)){
      item.lastFailure={...parsed.data,at};
    }
  }
  return items;
}
