import { z } from "zod";
import { sessionHost } from "./session-host";

const count=z.number().int().nonnegative().safe();
const port=z.number().int().min(1).max(65535);
const address=z.string().max(45).ip();
export const flowRow=z.object({
  direction:z.enum(["in","out","udp_in","udp_out","unknown"]).optional(),
  first:count.optional(),last:count.optional(),since:count.optional(),
  domain:z.string().max(253).regex(/^[a-z0-9.-]+$/).optional(),
  process:z.string().max(32).regex(/^[a-zA-Z0-9_.+-]+$/).optional(),
  local:address,remote:address,localPort:port,remotePort:port,
  protocol:z.enum(["TCP","UDP"]),tx:count,rx:count,
}).strict();
const batch=z.object({
  id:z.string().regex(/^[0-9a-f]{32}$/),epoch:z.string().uuid(),
  start:count,end:count,omitted:count.max(2048),skipped:count,tx:count,rx:count,
  rows:z.array(flowRow).max(2048),
}).strict();

const receipt=batch.pick({id:true,epoch:true,start:true,end:true}).strip();
export function rejectedFlow(raw:unknown,epoch:string,now:number){
  const b=receipt.safeParse(raw).data;
  if(!b || b.epoch!==epoch)return null;
  const reason=b.end>now+60000?"clock":b.start<now-600000?"expired":"invalid";
  return {id:b.id,reason} as const;
}

export function flowWindow(raw:unknown,epoch:string,now:number,dns=false,process=false) {
  const b=batch.safeParse(raw).data;
  if (!b || b.epoch!==epoch || b.start>=b.end || b.end>now+60000 ||
      b.start<now-600000 || b.rows.length+b.omitted>2048) return null;
  const seen=new Set<string>();
  for(const r of b.rows){
    const id=JSON.stringify([r.local,r.localPort,r.remote,r.remotePort,r.protocol]);
    if(seen.has(id) || (!dns && r.domain) || (!process && r.process))return null;
    seen.add(id);
    if(r.direction && r.direction!=="unknown"){
      if ((r.protocol==="UDP")!==r.direction.startsWith("udp_") || !r.first || !r.last || !r.since ||
          r.first<b.start || r.last>b.end || r.last<r.first || r.since>r.last)return null;
      if(r.since>r.first){
        // Older meters retain the latest SYN but count bytes across TCP port reuse.
        if(r.protocol!=="TCP")return null;
        r.direction="unknown";
        delete r.since;
        delete r.domain;
        delete r.process;
      }
    }
  }
  for (const key of ["tx","rx"] as const) {
    const sum=b.rows.reduce((n,r)=>n+r[key],0);
    if (sum>b[key] || (!b.omitted && sum!==b[key])) return null;
  }
  return {batchId:b.id,start:new Date(b.start),at:new Date(b.end),tx:b.tx,rx:b.rx,
    skipped:b.skipped,omitted:b.omitted,rows:b.rows};
}

export const egressSubject=(r:Flow)=>r.protocol+" / "+r.remote+" / "+r.remotePort;

export function egressSamples(agentId:string,window:NonNullable<ReturnType<typeof flowWindow>>){
  const host=sessionHost(agentId,new Set(window.rows.map(r=>r.local)));
  const samples=new Map<string,{first:Date;since:Date;at:Date;tx:number;rx:number;localPort:number;groups:number;
    domain?:string;process?:string;remote:string;port:number;protocol:string}>();
  for(const r of window.rows){
    if(!["out","udp_out"].includes(r.direction??"") || !r.first || !r.last || !r.since)continue;
    if(host.isSelf(r.remote))continue;
    const subject=egressSubject(r);
    const prior=samples.get(subject);
    if(!prior){
      samples.set(subject,{remote:r.remote,port:r.remotePort,protocol:r.protocol,at:new Date(r.last),first:new Date(r.first),since:new Date(r.since),
        tx:r.tx,rx:r.rx,groups:1,localPort:r.localPort,domain:r.domain,process:r.process});
    }else{
      prior.groups++;
      prior.tx+=r.tx;prior.rx+=r.rx;
      prior.at=new Date(Math.max(+prior.at,r.last));
      prior.first=new Date(Math.min(+prior.first,r.first));
      if(prior.domain!==r.domain)prior.domain=undefined;
      if(prior.process!==r.process)prior.process=undefined;
    }
  }
  return Array.from(samples,([subject,v])=>({...v,agentId,batchId:window.batchId,subject}));
}

type Flow=z.infer<typeof flowRow>;
export function associationHints(previous:Flow[],rows:Flow[]){
  const domains=new Map<string,Set<string>>();
  const processes=new Map<string,Set<string>>();
  const key=(r:Flow)=>JSON.stringify([r.local,r.localPort,r.remote,r.remotePort,r.protocol,r.since]);
  for(const r of [...previous,...rows]){
    if(r.domain){
      const names=domains.get(r.remote)??new Set<string>();
      names.add(r.domain);domains.set(r.remote,names);
    }
    if(r.process&&r.since&&r.protocol==="TCP"){
      const names=processes.get(key(r))??new Set<string>();
      names.add(r.process);processes.set(key(r),names);
    }
  }
  const single=(names?:Set<string>)=>names?.size===1?[...names][0]:undefined;
  return rows.map(r=>({
    domainHint:!r.domain?single(domains.get(r.remote)):undefined,
    processHint:!r.process&&r.since?single(processes.get(key(r))):undefined,
    shared:!r.domain&&(domains.get(r.remote)?.size??0)>1,
  }));
}
