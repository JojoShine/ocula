import {randomUUID} from "node:crypto";
import type {PrismaClient} from "@prisma/client";
import type {z} from "zod";
import type {BusinessRule} from "./business";
import {encryptRawPayload,getVaultTtlDays} from "./ephemeral-vault";
import {packetAgent,packetScope,type riskPacket} from "./risk-packet";
import {reportingCatalog} from "./agent-reporting";

const minute=60000;
const successful=(status:number)=>status>=200 && status<300;
export const sampleKey=(id:string,status:number)=>id+(successful(status)?":ok":":other");
export type SampleCandidate={index:number;visitId:string;agentId:string;endpointId:string;occurredAt:Date;authType:string;httpStatus:number;passwordCheck?:string};

// Risk receipts go first. Allocate remaining slots across the batch, never in arrival order alone.
export async function reserveSamples(db:PrismaClient,events:SampleCandidate[],limit:number){
  const now=Date.now();
  const candidates=events.filter(e=>Math.abs(+e.occurredAt-now)<=5*minute);
  if(!candidates.length||limit<1)return [];
  const ids=candidates.map(e=>e.endpointId);
  const active={expiresAt:{gt:new Date(now)}};
  const recent={...active,endpointId:{in:ids},createdAt:{gt:new Date(now-15*minute)}};
  if(ids.length===1){
    const ok={gte:200,lt:300};
    const httpStatus=successful(candidates[0].httpStatus)?ok:{not:ok};
    if(await db.endpointSample.findFirst({where:{...recent,httpStatus},select:{id:true}}))return [];
  }
  return db.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('ocula:endpoint-sample-reservation',0))`;
    const free=Math.min(limit,3000-await tx.endpointSample.count({where:active}));
    if(free<=0)return [];
    const existing=await tx.endpointSample.groupBy({by:["endpointId","httpStatus"],where:{...active,endpointId:{in:ids}},_max:{createdAt:true}});
    const last=new Map<string,number>();
    for(const e of existing){
      const key=sampleKey(e.endpointId,e.httpStatus);
      last.set(key,Math.max(last.get(key)??0,e._max.createdAt?.getTime()??0));
    }
    const lastAt=(e:SampleCandidate)=>last.get(sampleKey(e.endpointId,e.httpStatus))??0;
    // Keep the 20-slot refresh budget, but let uncovered endpoints use spare
    // slots in the Agent's bounded receipt after risk evidence is allocated.
    const chosen=candidates.filter(e=>!lastAt(e)).slice(0,free);
    const refreshSlots=Math.min(20,free)-chosen.length;
    if(refreshSlots>0){
      const refresh=candidates.filter(e=>lastAt(e)&&lastAt(e)<=now-15*minute);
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
    const rows=await tx.endpointSample.findMany({where:{endpointId,ciphertext:{not:null}},orderBy:[{createdAt:"desc"},{id:"desc"}],select:{id:true,httpStatus:true}});
    // Keep the latest of each class even during a run of consecutive failures.
    if(rows.length>3){
      const keep=new Set(rows.slice(0,2).map(x=>x.id));
      const other=rows.find(x=>successful(x.httpStatus)!==successful(rows[0].httpStatus));
      if(other)keep.add(other.id);
      if(keep.size<3)keep.add(rows[2].id);
      await tx.endpointSample.deleteMany({where:{endpointId,id:{in:rows.filter(x=>!keep.has(x.id)).map(x=>x.id)}}});
    }
    return true;
  });
}
