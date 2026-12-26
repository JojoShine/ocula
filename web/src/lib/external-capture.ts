import type {ExternalAlert,Prisma} from "@prisma/client";
import {readFile,stat} from "node:fs/promises";
import {z} from "zod";
import {directory,pair} from "./passive-http";
import {reportingCatalog,reportingPolicy} from "./agent-reporting";
import {desiredPolicy} from "./agent-policy";
import {packetAgent,packetScope,riskPacket} from "./risk-packet";
import {fields} from "./business-evidence";

const queued=pair.extend({
  at:z.string(),agentId:z.string(),visitId:z.string(),host:z.string(),method:z.string(),
  path:z.string(),status:z.number().int(),
});
type Row=z.infer<typeof queued>;
type Hit=Pick<ExternalAlert,"id"|"provider"|"host"|"method"|"path"|"observedAt"|"httpStatus">;

// CRS reports only the last component of ARGS. Never guess between repeated keys.
export function utf8Collision(alert:Pick<ExternalAlert,"provider"|"ruleKey"|"matchContext">,row:z.infer<typeof pair>){
  if(alert.provider!=="crs"||alert.ruleKey!=="941310")return false;
  const field=/^请求参数 · ([a-zA-Z0-9_]+)(?: · 请求 1 条规则 · 参考分 \d+)?$/.exec(alert.matchContext??"")?.[1];
  if(!field)return false;
  for(const headers of [row.requestHeaders,row.responseHeaders]){
    const mime=headers["content-type"];
    if(mime && !/^application\/(?:json|x-www-form-urlencoded)(?: *; *charset=utf-?8)?$/i.test(mime))return false;
  }
  const matches:unknown[]=[];
  function collect(value:unknown){
    if(!value||typeof value!=="object"||matches.length>1)return;
    for(const [key,child] of Object.entries(value)){
      if(key.split(".").pop()===field)matches.push(child);
      collect(child);
    }
  }
  collect(row.query);
  collect(row.request);
  const text=matches[0];
  if(matches.length!==1||typeof text!=="string"||!/^[\p{Script=Han} ]{2,64}$/u.test(text))return false;
  // Only the ordered high bytes in complete Han characters explain the legacy rule.
  const bytes=Buffer.from(text,"utf8");
  const start=bytes.indexOf(0xbc);
  return start>=0 && bytes.indexOf(0xbe,start+1)>=0;
}

// The receipt is a temporary file UUID and row number, never a feed-supplied body.
export async function readCaptures(hits:Hit[],refs:Map<string,string>){
  const result=new Map<string,Row>();
  const files=new Map<string,unknown[]>();
  for(const hit of hits){
    const ref=refs.get(hit.id)?.match(/^([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}):(\d{1,5})$/);
    if(!ref || !hit.observedAt || (hit.provider!=="crs"&&hit.provider!=="zap"))continue;
    let rows=files.get(ref[1]);
    if(!rows){
      if(files.size>=40)continue;
      const file=directory+"/"+ref[1]+".json";
      try{
        const info=await stat(file);
        if(!info.isFile()||info.size>2097152||Date.now()-info.mtimeMs>600000)continue;
        const parsed:unknown=JSON.parse(await readFile(file,"utf8"));
        if(!Array.isArray(parsed))continue;
        rows=parsed;
        files.set(ref[1],parsed);
      }catch(e){
        if(e instanceof Error && "code" in e && e.code==="ENOENT")continue;
        throw e;
      }
    }
    const row=queued.safeParse(rows[Number(ref[2])]).data;
    if(row && row.host===hit.host && row.method===hit.method && row.path===hit.path &&
       Date.parse(row.at)===+hit.observedAt && (hit.provider==="zap"||row.status===hit.httpStatus))
      result.set(hit.id,row);
  }
  return result;
}

function form(value:unknown){
  const data=fields.safeParse(value).data;
  if(!data)return;
  const params=new URLSearchParams();
  for(const [key,v] of Object.entries(data))params.set(key,String(redact(key,v)));
  return params.toString();
}
function redact(key:string,v:unknown){
  return /^(?:code|isPassword|passwordEnabled|passwordRequired|passwordPolicy)$/i.test(key)?"[filtered]":v;
}
function encode(value:unknown,headers:Record<string,string>){
  if(value==null)return;
  return headers["content-type"]?.startsWith("application/x-www-form-urlencoded")
    ?form(value):JSON.stringify(value,redact);
}

export function filteredPacket(row:z.infer<typeof pair>){
  return riskPacket.safeParse({
    requestHeaders:row.requestHeaders,responseHeaders:row.responseHeaders,
    queryString:form(row.query),requestBody:encode(row.request,row.requestHeaders),
    responseBody:encode(row.response,row.responseHeaders),truncated:false,
  }).data;
}

export async function authorizedCapture(tx:Prisma.TransactionClient,row:Row){
  if(!process.env.OCULA_VAULT_KEY?.trim())return;
  const visit=await tx.apiVisit.findFirst({
    where:{id:row.visitId,agentId:row.agentId,occurredAt:new Date(row.at),httpStatus:row.status,
      endpoint:{resourceKind:"api",method:row.method,normalizedPath:row.path,
        asset:{host:row.host,inventoryExcluded:false,status:{not:"ignored"},exposure:{not:"internal"}}}},
    select:{endpointId:true,endpoint:{select:{observedPort:true}}},
  });
  if(!visit)return;
  const agent=await tx.agentNode.findFirst({where:{id:row.agentId,status:"active",mode:"unified"},select:{collectionPolicy:true}});
  if(!agent||!desiredPolicy(agent.collectionPolicy).network)return;
  const policy=await reportingPolicy(tx,agent.collectionPolicy);
  const scopes=policy?(policy.passive&&policy.packets?policy.scopes:[]):
    packetAgent(row.agentId)&&process.env.OCULA_PASSIVE_AGENT_IDS?.split(",").includes(row.agentId)
      ?(await reportingCatalog(tx)).flatMap(o=>o.scopes):[];
  if(!packetScope(scopes,row.host,row.path,visit.endpoint.observedPort))return;
  const packet=filteredPacket(row);
  if(!packet)return;
  return {agentId:row.agentId,visitId:row.visitId,endpointId:visit.endpointId,port:visit.endpoint.observedPort,
    packet:{...packet,requestHeaders:{host:row.host,...packet.requestHeaders},responseStatus:row.status,maskedOnly:true}};
}
export type Capture=NonNullable<Awaited<ReturnType<typeof authorizedCapture>>>;
