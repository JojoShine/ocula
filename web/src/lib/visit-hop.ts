import {createHash} from "node:crypto";
import {z} from "zod";
import {requestPathSchema,type IngestEvent} from "./protocol";

export const hopData=requestPathSchema.omit({requestKey:true,traceKey:true}).extend({
  peer:z.string().ip().optional(),port:z.number().int().positive().max(65535).optional(),
});
export type HopData=z.infer<typeof hopData>;

// Older network agents may have supplied the identifiers only on a security event.
function legacyKeys(event:IngestEvent){
  const headers=Object.entries(event.ephemeralRaw?.requestHeaders??{});
  const header=(key:string)=>headers.find(([k])=>k.toLowerCase()===key)?.[1]??"";
  const id=event.attackTrace?.requestId??header("x-request-id");
  const parent=event.attackTrace?.traceparent??header("traceparent");
  const match=/^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/i.exec(parent);
  const digest=(value:string)=>createHash("sha256").update(value).digest("hex");
  return {
    requestKey:/^(?:[a-f0-9]{16,64}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i.test(id)&&/[1-9a-f]/i.test(id)?digest(id):undefined,
    traceKey:match&&/[1-9a-f]/i.test(match[1])&&/[1-9a-f]/i.test(match[2])?digest(match[1].toLowerCase()):undefined,
  };
}

export function visitHop(event:IngestEvent,source:string){
  const p=event.requestPath;
  const network=source==="network";
  if(!network&&!source.startsWith("log:"))return;
  const legacy=network?event.attackTrace:undefined;
  const {requestKey,traceKey}=p??(network?legacyKeys(event):{});
  const target=p?.target??(legacy?.targetIp&&legacy.targetPort?{ip:legacy.targetIp,port:legacy.targetPort}:undefined);
  // Never accept upstream attempts from packet headers or capture targets from logs.
  const data=hopData.safeParse({
    peer:event.quality?.peerIp??legacy?.peerIp, durationMs:p?.durationMs??legacy?.durationMs,
    ...(network?{target,port:event.capturePort}:{attempts:p?.attempts,partial:p?.partial}),
  }).data;
  if(!data||(!requestKey&&!traceKey&&!data.port&&!data.target&&!data.attempts?.length&&data.durationMs===undefined))return;
  return {create:{source,at:new Date(event.occurredAt),requestKey,traceKey,data}};
}
