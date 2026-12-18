import { attachSample } from "./endpoint-samples";
import type { PrismaClient } from "@prisma/client";
import { packetAgent,packetScope,riskPacket } from "./risk-packet";
import type { BusinessRule } from "./business";
import { validBusinessHeader } from "./business-headers";
import { z } from "zod";
import { getVaultTtlDays, storePersistentRawEvidence } from "./ephemeral-vault";
import { PACKET_FACT_STATUSES, PENDING_FACT_WHERE, RISK_EVIDENCE_WHERE } from "./fact-eligibility";

// Legacy projections and scoped HTTP packets have separate validation and receipt types.
export const businessContainer = /^(data|items|payload|params|filter|filters|criteria|searchParams|pageInfo|body|sorters|conditions|result|content|rows|list|records|menuList|meta|pagination|options|order|product|config|response|request)(?:\[(?:[0-9]|1[01])\])*$/i;
const word = /^[a-zA-Z_\p{Script=Han} -]{1,24}$/u;
const number = /^(0|[1-9][0-9]{0,6})(\.[0-9]{1,2})?$/;
export function validBusinessValue(path:string, value:string|number|boolean) {
  const parts=path.split(".");
  const key=parts.pop() ?? "";
  const text=String(value);
  if (/^\s*(bearer|basic|digest|token|password|secret|cookie|authorization)\b/i.test(text)) return false;
  if (parts.length>5 || !parts.every(p=>businessContainer.test(p)||/^\[(?:[0-9]|1[01])\]$/.test(p))) return false;
  if (/^(success|ok|enabled|disabled|active|visible|checked|selected|hasMore|hasNext|hasPrevious|ascending|descending|isAsc|isPassword|passwordEnabled|passwordRequired|isActive|isEnabled|isDeleted|isDefault|isVisible|isValid|isPublic)$/i.test(key)) return /^(0|1|true|false)$/.test(text);
  if (/^(page|pageNo|pageNum|pageSize|pageIndex|current|currentPage|rowsPerPage|perPage|start|length|draw|sortIndex|position|weight|stock|size|limit|offset|count|total|totalCount|totalPages|quantity|amount|price|sort|level|priority|retryCount)$/i.test(key)) return number.test(text);
  if (/^(status|state|type|action|category|sortBy|sortField|orderBy|orderType|direction|sortOrder|mode|method|language|unit|platform|passwordPolicy)$/i.test(key)) return word.test(text)||(text.length<=3&&number.test(text));
  if (/^(menuName|productName|categoryName|label|title|displayText|operationName)$/i.test(key)) return word.test(text);
  return /^code$/i.test(key)&&/^(0|1|200|400|401|403|404|500)$/.test(text);
}
export const fields=z.record(z.string().min(1).max(160),z.union([z.boolean(),z.number().finite(),z.string().max(64)])).refine(
  v=>Object.keys(v).length<=36 && Object.entries(v).every(([key,value])=>validBusinessValue(key,value)));
export const requestHeaders = z.record(z.string().max(32), z.string().max(256)).refine(
  headers => Object.entries(headers).every(([name, value]) => validBusinessHeader(name, value))
);
const id=z.string().min(1).max(64);
const attachment=z.union([z.object({
  id,
  snapshot:z.object({requestHeaders:requestHeaders.optional(),request:fields.optional(),response:fields.optional()}).strict()
    .refine(v=>Object.keys(v.requestHeaders??{}).length+Object.keys(v.request??{}).length+Object.keys(v.response??{}).length>0),
}).strict(),z.object({id,packet:riskPacket}).strict()]);
export const businessDelivery=z.object({businessEvidence:z.array(attachment).min(1).max(100)}).strict();

export async function attachBusinessEvidence(db:PrismaClient,agentId:string,items:z.infer<typeof attachment>[],managed?:BusinessRule[]) {
  let stored=0;
  const ttl=Math.min(getVaultTtlDays() || 1,1);
  for(const item of items){
    const {id}=item;
    const packet="packet" in item?item.packet:undefined;
    const snapshot="snapshot" in item?item.snapshot:undefined;
    if(managed ? !packet || !managed.length : packet&&!packetAgent(agentId))continue;
    if(id.startsWith("sample_")){
      if(packet&&await attachSample(db,agentId,id,packet,managed))stored++;
      continue;
    }
    const ok=await db.$transaction(async tx=>{
      const evidence=await tx.factEvidence.findFirst({
        where:{id,agentId,...RISK_EVIDENCE_WHERE,fact:packet?{...PENDING_FACT_WHERE,status:{in:PACKET_FACT_STATUSES}}:PENDING_FACT_WHERE,vault:null},
        select:{maskedRequestJson:true,httpStatus:true,
          fact:{select:{asset:{select:{host:true}},endpoint:{select:{normalizedPath:true,observedPort:true}}}}},
      });
      const metadata=evidence?.maskedRequestJson;
      if(!evidence||!metadata||typeof metadata!=="object"||Array.isArray(metadata))return false;
      const {businessPendingUntil:until,packetPending,...other}=metadata;
      if(!!packet!==(packetPending===true))return false;
      if(typeof until!=="number"||until<Date.now())return false;
      if(packet){
        const {asset,endpoint}=evidence.fact;
        const rules=managed??(await tx.businessSystem.findMany({select:{rules:true}})).flatMap(s=>s.rules as BusinessRule[]);
        if(!packetScope(rules,asset.host,endpoint.normalizedPath,endpoint.observedPort))return false;
      }
      const claimed=await tx.factEvidence.updateMany({
        where:{id,agentId,excludedAt:null,maskedRequestJson:{path:["businessPendingUntil"],equals:until}},
        data:{maskedRequestJson:{...other,businessSnapshot:true,snapshotExpiresAt:Date.now()+ttl*86400000,...(packet&&{packetSnapshot:true})}},
      });
      if(claimed.count!==1)return false;
      if(packet)await storePersistentRawEvidence(id,{
        ...packet,requestHeaders:{host:evidence.fact.asset.host,...packet.requestHeaders},
        maskedOnly:true,responseStatus:evidence.httpStatus,
      },tx,ttl);
      else if(snapshot)await storePersistentRawEvidence(id,{
        requestHeaders:snapshot.requestHeaders,
        requestBody:snapshot.request?JSON.stringify(snapshot.request):undefined,
        responseBody:snapshot.response?JSON.stringify(snapshot.response):undefined,
        responseStatus:evidence.httpStatus,
      },tx,ttl);
      return true;
    });
    if(ok)stored++;
  }
  return stored;
}
