import {Prisma} from "@prisma/client";
import {discovery} from "./log-discovery";
import {serviceNames} from "./agent-log-sources";
import {declaredService,ruleTopic} from "./passive-topics";
import type {KnowledgeEntry} from "./knowledge";

type Db=Prisma.TransactionClient;
type Signal={
  id:string;host:string;serviceName:string|null;status:string;code:string;name:string;
  count:number;last:Date;method:string;path:string;assignee:string|null;
};

// Count retained, live evidence only. Replayed archives and reviewed cases cannot re-open a signal.
export async function passiveSignals(db:Db) {
  return db.$queryRaw<Signal[]>`
    SELECT f.id,a.host,a."serviceName",f.status,r.code,r.name, count(DISTINCT e."occurredAt")::int AS count,
           max(e."occurredAt") AS last,p.method,p."normalizedPath" AS path,f.assignee
    FROM "RiskFact" f JOIN "Asset" a ON a.id=f."assetId"
    JOIN "ApiEndpoint" p ON p.id=f."endpointId" JOIN "RiskRule" r ON r.id=f."ruleId"
    JOIN "FactEvidence" e ON e."factId"=f.id JOIN "AgentNode" n ON n.id=e."agentId"
    WHERE NOT a."inventoryExcluded" AND a.status <> 'ignored' AND f."excludedAt" IS NULL
      AND f.status IN ('open','observing','confirmed','reopened') AND f.source IN ('passive_traffic','both')
      AND f."lastSeenAt" >= CURRENT_TIMESTAMP - INTERVAL '24 hours' AND n.mode <> 'replay'
      AND e."excludedAt" IS NULL AND e."occurredAt" BETWEEN CURRENT_TIMESTAMP - INTERVAL '24 hours' AND CURRENT_TIMESTAMP
      AND (r.code <> 'PATH_TRAVERSAL_OR_LFI' OR e."attackImpact" IS NOT NULL)
    GROUP BY f.id,a.id,p.id,r.id ORDER BY max(e."occurredAt") DESC,f.id`;
}

export function matchesSignal(item:KnowledgeEntry,signal:Pick<Signal,"code"|"count"|"serviceName">) {
  if(!item.passive || item.passive.ruleCode!==signal.code || signal.count<item.passive.minEvidence)return false;
  if(!item.product)return true;
  const {product,version}=declaredService(signal.serviceName??"");
  return product===item.product && (!item.passive.versions || !!version && item.passive.versions.includes(version));
}

export function indexChecks(items:KnowledgeEntry[]) {
  const byCode=new Map<string,KnowledgeEntry[]>();
  for(const item of items) if(item.passive) {
    const list=byCode.get(item.passive.ruleCode)??[];
    list.push(item);
    byCode.set(item.passive.ruleCode,list);
  }
  return (signal:Signal)=>(byCode.get(signal.code)??[]).filter(item=>matchesSignal(item,signal));
}

export async function componentInventory(db:Db,now=Date.now()){
  const [agents,assets]=await Promise.all([
    db.agentNode.findMany({where:{status:"active",mode:{not:"replay"},logDiscovery:{not:Prisma.DbNull}},select:{name:true,logDiscovery:true}}),
    db.asset.findMany({where:{inventoryExcluded:false,status:{not:"ignored"},serviceName:{not:null}},select:{host:true,serviceName:true}}),
  ]);
  const registered=assets.flatMap(a=>a.serviceName?[{scope:a.host,...declaredService(a.serviceName),source:"资产登记"}]:[]);
  const reported=agents.flatMap(agent=>{
    const snapshot=discovery.safeParse(agent.logDiscovery).data;
    if(!snapshot || now-snapshot.at>86400000 || snapshot.at>now+60000)return [];
    return [...new Set(snapshot.services.map(s=>serviceNames[s.service]))].map(product=>({
      scope:agent.name,product,version:null,source:"节点上报",
    }));
  });
  return [...registered,...reported];
}

export function stage(signal:Pick<Signal,"status"|"code">) {
  if(signal.status==="confirmed")return "confirmed";
  if(signal.status==="observing" || !ruleTopic(signal.code) ||
    ["SQLI_ATTACK_DETECTED","XSS_ATTACK_DETECTED","CMD_INJECTION_OR_SSRF"].includes(signal.code))return "watch";
  return "suspected";
}
