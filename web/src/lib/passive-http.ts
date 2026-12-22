import { randomUUID } from "node:crypto";
import { mkdir, readdir, rename, statfs, writeFile } from "node:fs/promises";
import type { PrismaClient } from "@prisma/client";
import { z } from "zod";
import { businessContainer, fields, requestHeaders, validBusinessValue } from "./business-evidence";
import { parseAssetAuthority } from "./asset-host";
import { normalizePath } from "./detector";
import type { IngestEvent } from "./protocol";

export const directory = "/dev/shm/ocula-passive";
const scope = z.object({host:z.string(),port:z.number().optional(),path:z.string().regex(/^\/[a-zA-Z0-9_/-]+$/)});
function validBody(value:unknown, depth=0):boolean {
  if(depth>8)return false;
  if(value===null)return true;
  if(Array.isArray(value))return value.length<=512 && value.every(v=>validBody(v,depth+1));
  if(typeof value!=="object")return false;
  return Object.entries(value).every(([k,v])=>{
    if(!/^[a-zA-Z]{1,32}$/.test(k))return false;
    if(businessContainer.test(k))return validBody(v,depth+1);
    return (typeof v==="string"||typeof v==="number"||typeof v==="boolean") && validBusinessValue(k,v);
  });
}
const body = z.unknown().refine(v=>v===undefined||validBody(v));
export const pair = z.object({requestHeaders,responseHeaders:requestHeaders,query:fields.optional(),request:body,response:body}).strict();

export function passiveRecord(event:IngestEvent, payload:unknown, rules:unknown[]) {
  const host=parseAssetAuthority(event.host)?.host;
  const path=normalizePath(event.rawPath);
  if(!host || !/^[a-z0-9.-]+$/.test(host) || !/^\/[A-Za-z0-9_./:{}-]+$/.test(path) ||
    path.split("/").some(part=>part===".."||part==="."||part.length>64) ||
    !/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(event.method))return;
  if(!rules.some(r=>{
    const parsed=scope.safeParse(r);
    return parsed.success && parsed.data.host===host && (!parsed.data.port || parsed.data.port===event.attackTrace?.targetPort) &&
      (path===parsed.data.path||path.startsWith(parsed.data.path+"/"));
  }))return;
  const checked=pair.safeParse(payload);
  if(!checked.success || Buffer.byteLength(JSON.stringify(checked.data))>16384)return;
  return {at:event.occurredAt,host,path,method:event.method,status:event.statusCode,...checked.data};
}

// Only the local worker gets the temporary reference. No visit or Agent IDs enter the HAR.
export async function enqueuePassive(db:PrismaClient, agentId:string, events:IngestEvent[], input:unknown,managed?:unknown[],visits?:Map<number,string>) {
  if((managed ? !managed.length : !process.env.OCULA_PASSIVE_AGENT_IDS?.split(",").includes(agentId)) ||
     !input || typeof input!=="object" || !("events" in input) || !Array.isArray(input.events))return;
  const raw:unknown[]=input.events;
  const candidates=raw.flatMap((item,i)=>item && typeof item==="object" && "passiveHttp" in item && events[i]
    ? [{event:events[i],pair:item.passiveHttp,visitId:visits?.get(i)}]:[]);
  if(!candidates.length)return;
  const rules=managed??(await db.businessSystem.findMany({select:{rules:true}})).flatMap(s=>Array.isArray(s.rules)?s.rules:[]);
  const records=candidates.flatMap(c=>{
    const row=passiveRecord(c.event,c.pair,rules);
    return row?[{...row,...(c.visitId&&{agentId,visitId:c.visitId})}]:[];
  });
  if(!records.length)return;
  await mkdir(directory,{recursive:true,mode:0o700});
  const stat=await statfs(directory);
  if(stat.bavail*stat.bsize<32*1024*1024 || (await readdir(directory)).length>=512)throw new Error("Queue full");
  const file=directory+"/"+randomUUID();
  await writeFile(file+".tmp",JSON.stringify(records),{mode:0o600,flag:"wx"});
  await rename(file+".tmp",file+".json");
  return records.length;
}
