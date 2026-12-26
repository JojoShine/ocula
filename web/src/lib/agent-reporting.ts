import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { businessRule } from "./business";
import { desiredPolicy } from "./agent-policy";

const counter=z.number().int().nonnegative().safe();
export const reportingStats=z.object({
  statsReceivedAt:counter,
  reporting:z.object({https:z.boolean(),revision:z.string().max(64),passive:counter,packets:counter,
    lastPassive:counter,lastPacket:counter,errors:counter}),
});
const id=z.string().min(1).max(100);
export const reportingInput=z.object({
  passive:z.boolean(),packets:z.boolean(),businessIds:z.array(id).max(128),
  fingerprint:z.string().max(64),revision:z.string().max(64),
}).strict();
export type ReportingInput=z.infer<typeof reportingInput>;
const off={passive:false,packets:false,businessIds:[],fingerprint:"",revision:"disabled"};
export function reportingConfig(input:unknown) {
  if (!input || typeof input!=="object" || !("reporting" in input)) return null;
  // Never revert a managed node to the environment allowlists on malformed settings.
  return reportingInput.safeParse(input.reporting).data ?? off;
}

export function reportingOptions(systems:{id:string;name:string;rules:unknown}[]) {
  return systems.map(({id,name,rules})=>{
    const scopes=(Array.isArray(rules)?rules:[]).flatMap(raw=>{
      const r=businessRule.safeParse(raw).data;
      if(!r?.host || !/^[a-z0-9.-]+$/.test(r.host) || !r.path ||
        !/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(r.path))return [];
      return [{host:r.host,path:r.path,...(r.port?{port:r.port}:{})}];
    });
    return {id,name,scopes};
  });
}

export async function reportingCatalog(db:Prisma.TransactionClient,businessIds?:string[]){
  return reportingOptions(await db.businessSystem.findMany({
    where:businessIds?{id:{in:businessIds}}:undefined,select:{id:true,name:true,rules:true},orderBy:{id:"asc"},
  }));
}

export function approval(options:ReturnType<typeof reportingOptions>,ids:string[]) {
  const selected=options.filter(o=>ids.includes(o.id));
  const scopes=selected.flatMap(o=>o.scopes);
  if(!ids.length || selected.length!==ids.length || selected.some(o=>!o.scopes.length) ||
     scopes.length>128 || JSON.stringify(scopes).length>65536)return null;
  const fingerprint=createHash("sha256").update(JSON.stringify(selected.map(o=>[o.id,o.scopes]))).digest("hex");
  return {scopes,fingerprint};
}

export async function reportingPolicy(db:Prisma.TransactionClient,collection:unknown,catalog?:ReturnType<typeof reportingOptions>) {
  const config=reportingConfig(collection);
  if(!config)return null;
  const {passive,packets,revision,businessIds}=config;
  const disabled={passive:false,packets:false,scopes:[],revision};
  if(!passive&&!packets)return disabled;
  if(process.env.OCULA_VAULT_KEY?.trim() && desiredPolicy(collection).network){
    const match=approval(catalog??await reportingCatalog(db,businessIds),businessIds);
    if(match && match.fingerprint===config.fingerprint)return {passive,packets,revision,scopes:match.scopes};
  }
  return {...disabled,revision:"paused"};
}

const engine=z.object({checked:counter,at:counter});
const batch=z.object({failed:z.boolean(),at:counter.optional(),checked:counter.optional(),alerts:counter.optional(),
  totalChecked:counter.optional(),totalHits:counter.optional(),since:counter.optional()});
const detectorState=z.object({at:counter,failed:z.boolean(),queued:counter,expired:counter,
  batches:z.object({crs:batch.optional(),zap:batch.optional(),sigma:batch.optional(),
    crowdsec:batch.optional(),suricata:batch.optional()}).optional(),
  crs:engine.optional(),zap:engine.optional(),enabled:z.array(z.enum(["crs","zap"])).max(2)});
export async function detectorStatus(){
  try {
    return detectorState.parse(JSON.parse(await readFile("/dev/shm/ocula-http-status.json","utf8")));
  } catch(error) {
    if((error as NodeJS.ErrnoException).code!=="ENOENT")console.warn("Invalid HTTP detector status");
    return null;
  }
}
