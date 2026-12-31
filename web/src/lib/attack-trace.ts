import {isIP} from "node:net";
import {sanitizeText} from "./detector";
import {sanitizeRequestBodyPreview} from "./request-packet";
import type {IngestEvent} from "./protocol";

function ip(raw?:string) {
  const value=raw?.trim();
  if (!value || value.includes("%") || !isIP(value)) return null;
  return isIP(value)===6 ? new URL("http://["+value+"]").hostname.slice(1,-1) : value;
}

function safe(value:string, limit=128) {
  return sanitizeText(value.slice(0,limit).replace(/[\x00-\x1f\x7f]/g," ")
    .replace(/\b(?:bearer|basic)\s+\S+|(?:token|password|passwd|secret|key|cookie|session|authorization)\s*[:=]\s*[^;]+/ig,"[已遮蔽]"));
}

export function visitSource(event:IngestEvent, agentId:string|null,
  trusted=(process.env.OCULA_TRUSTED_PROXY_HOPS??"").split(",").map(v=>v.trim())) {
  const t=event.attackTrace;
  const headers=event.ephemeralRaw?.requestHeaders??{};
  const header=(key:string)=>Object.entries(headers).find(([k])=>k.toLowerCase()===key)?.[1]??"";
  const peerIp=agentId ? ip(event.quality?.peerIp??t?.peerIp) : null;
  const realIp=ip(t?.realIp??header("x-real-ip"));
  const xff=event.quality?.peerIp ? (event.quality.invalid?"invalid":event.quality.forwarded?.join(",")??"") :
    t?.xff??header("x-forwarded-for");
  const chain=xff ? xff.split(",").map(ip) : [];
  const invalid=chain.length>16 || chain.includes(null) || xff.length>=1024;
  const forwarded=invalid?[]:chain as string[];
  const hops=xff || event.quality?.peerIp ? forwarded : realIp?[realIp]:[];
  let sourceIp=peerIp || (agentId ? ip(event.sourceIp) : null);
  let sourceBasis=peerIp?"peer":sourceIp?"reported":"unknown";
  if (peerIp && agentId) {
    for (const hop of [...hops].reverse()) {
      if (!trusted.includes(agentId+"@"+sourceIp)) break;
      sourceIp=hop;
      sourceBasis="proxy";
    }
  }
  return {sourceIp,sourceBasis,peerIp,forwarded,realIp,invalid};
}

export function attackTrace(event:IngestEvent,agentId:string|null,trusted?:string[]) {
  const {sourceIp,sourceBasis,peerIp,forwarded,realIp,invalid}=visitSource(event,agentId,trusted);
  const t=event.attackTrace;
  const headers=event.ephemeralRaw?.requestHeaders??{};
  const header=(key:string)=>Object.entries(headers).find(([k])=>k.toLowerCase()===key)?.[1]??"";
  const traceparent=t?.traceparent??header("traceparent");
  const requestId=t?.requestId??header("x-request-id");
  const names=(keys:string[])=>keys.slice(0,24).map(k=>safe(k,64));
  const body=sanitizeRequestBodyPreview(event.maskedRequest.bodyPreview);
  const media=(v?:string)=>v?.split(";")[0].match(/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i)?.[0]??null;
  const trace={
    agentId,peerIp,forwarded,realIp,invalid,targetIp:ip(t?.targetIp),targetPort:t?.targetPort??null,
    durationMs:t?.durationMs??null,userAgent:safe(t?.userAgent??header("user-agent"),1024),
    requestId:/^[a-zA-Z0-9_.:-]{1,128}$/.test(requestId)?safe(requestId):null,
    traceId:/^[\da-f]{2}-([\da-f]{32})-[\da-f]{16}-[\da-f]{2}$/i.exec(traceparent)?.[1]??null,
    captureId:event.attackRequestId??null, authType:event.authType,
    query:names(event.maskedRequest.queryKeys),headers:names(event.maskedRequest.headerKeys),
    requestType:media(event.maskedRequest.contentType),body:body?.shape??body?.kind??null,
    responseType:media(event.responseContentType),responseBytes:event.responseBytes,
    responseKeys:names(event.responseKeys),locations:names(event.securitySignals.map(s=>s.location)),
  };
  return {sourceIp,sourceBasis,trace};
}

export type Trace={visitId?:string}&Partial<ReturnType<typeof attackTrace>["trace"]>;
