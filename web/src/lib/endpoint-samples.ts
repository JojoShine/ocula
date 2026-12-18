import {randomUUID} from "node:crypto";
import type {PrismaClient} from "@prisma/client";
import type {z} from "zod";
import type {BusinessRule} from "./business";
import {encryptRawPayload,getVaultTtlDays} from "./ephemeral-vault";
import {packetAgent,packetScope,type riskPacket} from "./risk-packet";
import {reportingCatalog} from "./agent-reporting";

const minute=60000;
export type SampleCandidate={index:number;visitId:string;agentId:string;endpointId:string;occurredAt:Date;authType:string;httpStatus:number;passwordCheck?:string};

// Risk receipts go first. Allocate remaining slots across the batch, never in arrival order alone.
export async function reserveSamples(db:PrismaClient,events:SampleCandidate[],limit:number){
  const now=Date.now();
  const candidates=events.filter(e=>Math.abs(+e.occurredAt-now)<=5*minute);
  if(!candidates.length||limit<1)return [];
  const ids=candidates.map(e=>e.endpointId);
  const active={expiresAt:{gt:new Date(now)}};
  const recent={...active,endpointId:{in:ids},createdAt:{gt:new Date(now-15*minute)}};
  if(ids.length===1 && await db.endpointSample.findFirst({where:recent,select:{id:true}}))return [];
  return db.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('ocula:endpoint-sample-reservation',0))`;
    const free=Math.min(limit,3000-await tx.endpointSample.count({where:active}));
    if(free<=0)return [];
    const existing=await tx.endpointSample.groupBy({by:["endpointId"],where:{...active,endpointId:{in:ids}},_max:{createdAt:true}});
    const last=new Map(existing.map(e=>[e.endpointId,e._max.createdAt?.getTime()??0]));
    const lastAt=(e:SampleCandidate)=>last.get(e.endpointId)??0;
    // Keep the 20-slot refresh budget, but let uncovered endpoints use spare
    // slots in the Agent's bounded receipt after risk evidence is allocated.
    const chosen=candidates.filter(e=>!last.has(e.endpointId)).slice(0,free);
    const refreshSlots=Math.min(20,free)-chosen.length;
    if(refreshSlots>0){
      const refresh=candidates.filter(e=>last.has(e.endpointId)&&lastAt(e)<=now-15*minute);
      chosen.push(...refresh.sort((a,b)=>lastAt(a)-lastAt(b)).slice(0,refreshSlots));
    }
    const rows=chosen.map(({index,...event})=>({index,data:{...event,id:"sample_"+randomUUID(),expiresAt:new Date(now+minute)}}));
    if(rows.length)await tx.endpointSample.createMany({data:rows.map(r=>r.data)});
    return rows.map(({index,data})=>({index,id:data.id,packet:true}));
  });
}

export async function attachSample(db:PrismaClient,agentId:string,id:string,packet:z.infer<typeof riskPacket>,managed?:BusinessRule[]){
  if(!managed&&!packetAgent(agentId))return false;
  const rules=managed??(await reportingCatalog(db)).flatMap(o=>o.scopes);
  if(!rules.length)return false;
  return db.$transaction(async tx=>{
    const sample=await tx.endpointSample.findFirst({where:{id,agentId,ciphertext:null,expiresAt:{gt:new Date()},
      agent:{status:"active",samplePackets:true},endpoint:{resourceKind:"api",asset:{inventoryExcluded:false,exposure:{not:"internal"}}}},
      select:{endpointId:true,httpStatus:true,endpoint:{select:{normalizedPath:true,observedPort:true,asset:{select:{host:true}}}}}});
    if(!sample)return false;
    const {endpoint,endpointId}=sample;
    const {host}=endpoint.asset;
    if(!packetScope(rules,host,endpoint.normalizedPath,endpoint.observedPort))return false;
    const {iv,authTag,ciphertext}=encryptRawPayload({...packet,maskedOnly:true,
      requestHeaders:{host,...packet.requestHeaders},responseStatus:sample.httpStatus});
    const expiresAt=new Date(Date.now()+Math.min(1,getVaultTtlDays()||1)*86400000);
    const saved=await tx.endpointSample.updateMany({where:{id,agentId,ciphertext:null,expiresAt:{gt:new Date()}},
      data:{iv,authTag,ciphertext,expiresAt}});
    if(!saved.count)return false;
    const keep=await tx.endpointSample.findMany({where:{endpointId,ciphertext:{not:null}},orderBy:{createdAt:"desc"},take:3,select:{id:true}});
    await tx.endpointSample.deleteMany({where:{endpointId,ciphertext:{not:null},id:{notIn:keep.map(x=>x.id)}}});
    return true;
  });
}
