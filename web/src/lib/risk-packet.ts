import { z } from "zod";
import { validBusinessHeader } from "./business-headers";
import { mobileNumber } from "./bulk-evidence";
import type { EphemeralRawPayload } from "./ephemeral-vault";
import type { BusinessRule } from "./business";

export function packetAgent(id:string) {
  return process.env.OCULA_PACKET_AGENT_IDS?.split(",").some(v=>v.trim()===id)===true;
}

export function packetScope(rules:BusinessRule[],host:string,path:string,port:number) {
  return /^\/[a-zA-Z0-9_./:{}-]+$/.test(path) && !path.split("/").some(p=>p==="."||p==="..") &&
    rules.some(r=>r.host===host && r.path && (!r.port || r.port===port) &&
      (path===r.path||path.startsWith(r.path+"/")));
}

// Keep these constraints aligned with the Agent. Reject a credential-bearing
// attachment as a whole, including nested objects and repeated form keys.
const credential=/pass|pwd|token|session|cookie|auth|credential|secret|signature|ticket|key|csrf|xsrf|nonce|captcha|otp|pin|verify|verification|code|sid|jwt|accessid|clientid|openid|unionid|proof|assert|securityanswer|assertion|saml|login|cvv|cvc|salt|cert|sign|refresh|密[码钥]|口令|令牌|验证码/i;
const opaque=/bearer\s|basic\s|digest\s|-----BEGIN|eyJ[A-Za-z0-9_-]*\.|[a-z0-9_+/=-]{32,}|(pwd|pass\w*|token|auth\w*|secret|cookie|session|key)["'\s]*[:=]|[a-z]+:\/\/[^/\s]+@|[{}%]/i;
const safeKey=(k:string)=>/^[a-zA-Z_\p{Script=Han}][a-zA-Z0-9_\p{Script=Han}.\[\]-]{0,79}$/u.test(k) &&
  !["__proto__","constructor","prototype"].includes(k);
const sensitive=(k:string)=>credential.test(k.replace(/[_.-]/g,""));
const validScalar=(v:unknown)=>typeof v!=="string" || (v.length<=4096&&!opaque.test(v));
function validBody(text:string,form=false):boolean {
  if(!text)return true;
  if(form){
    for(const [key,value] of new URLSearchParams(text)) {
      if(!safeKey(key)||!validScalar(value)||(sensitive(key)&&value!=="[filtered]"))return false;
    }
    return !/%(?![0-9a-f]{2})/i.test(text);
  }
  let root:unknown;
  try{root=JSON.parse(text);}catch{return false;}
  let budget=4096,keys=0;
  function check(v:unknown,depth:number):boolean{
    if(depth>16||--budget<0)return false;
    if(!v||typeof v!=="object")return validScalar(v);
    if(Array.isArray(v))return v.every(child=>check(child,depth+1));
    keys+=Object.keys(v).length;
    return Object.entries(v).every(([k,value])=>safeKey(k)&&(sensitive(k)?value==="[filtered]":check(value,depth+1)));
  }
  if(!root || typeof root!=="object" || !check(root,0))return false;
  // Reject duplicate keys which JSON.parse would otherwise silently discard.
  let count=0,quoted=false;
  for(let i=0;i<text.length;i++) {
    if(quoted && text[i]==="\\")i++;
    else if(text[i]==='"')quoted=!quoted;
    else if(!quoted && text[i]===":")count++;
  }
  return count===keys;
}
const formType=(headers?:Record<string,string>)=>headers?.["content-type"]?.split(";")[0].trim().toLowerCase()==="application/x-www-form-urlencoded";
const headers=z.record(z.string().max(32),z.string().max(256)).refine(h=>Object.entries(h).every(([k,v])=>validBusinessHeader(k,v)));
export const riskPacket=z.object({
  requestHeaders:headers,responseHeaders:headers,queryString:z.string().max(8192).optional(),
  requestBody:z.string().max(65536).optional(),responseBody:z.string().max(65536).optional(),truncated:z.boolean(),
}).strict().refine(p=>Buffer.byteLength(JSON.stringify(p))<=81920 &&
  validBody(p.queryString??"",true) && validBody(p.requestBody??"",formType(p.requestHeaders)) &&
  validBody(p.responseBody??"",formType(p.responseHeaders)));

const hidden="[已遮蔽]";
type FieldCheck=(path:string,value:string|number|boolean)=>boolean;
function displayBody(text?:string,form=false,allowed?:FieldCheck,phonePaths?:ReadonlySet<string>):string|undefined{
  if(!text)return;
  if(form)return [...new URLSearchParams(text)].map(([key,value])=>encodeURIComponent(key)+"="+(allowed?.(key,value)?encodeURIComponent(value):hidden)).join("&");
  function mask(v:unknown,depth:number,key="",path="",unambiguous=true):unknown {
    if(allowed && (typeof v==="boolean"||typeof v==="number"||typeof v==="string") && allowed(path,v))return v;
    // Only a complete phone at a corroborated response path. Never expose the surrounding text.
    if(phonePaths?.size && unambiguous && /^(params|contact_?phone|contact_?mobile|plat_?phone)$/i.test(key) &&
      !sensitive(path) && mobileNumber(v) &&
      (phonePaths.has("$."+path) || phonePaths.has("$."+path.replace(/\[\d+\]/g,"[*]"))))return v;
    if(/^(page|pageNo|pageSize|count|total|status)$/i.test(key) && typeof v==="number" && Number.isInteger(v) && v>=0 && v<1000000)return v;
    if(typeof v==="boolean" && /^(ok|success|hasMore)$/i.test(key))return v;
    if(depth>16 || !v || typeof v!=="object")return hidden;
    if(Array.isArray(v))return v.map((item,i)=>mask(item,depth+1,"",path+"["+i+"]",unambiguous));
    return Object.fromEntries(Object.entries(v).map(([k,value])=>[k,mask(value,depth+1,k,path?path+"."+k:k,
      unambiguous && !/[.\[\]]/.test(k))]));
  }
  try{return JSON.stringify(mask(JSON.parse(text),0));}catch{return hidden;}
}

// Always construct a fresh DTO. In particular, never forward stored snippets.
export function displayPacket(raw:EphemeralRawPayload,allowed?:FieldCheck,phonePaths?:ReadonlySet<string>):EphemeralRawPayload {
  if(!raw.maskedOnly)return raw;
  return {
    maskedOnly:true,requestHeaders:raw.requestHeaders,responseHeaders:raw.responseHeaders,
    queryString:displayBody(raw.queryString,true,allowed),responseStatus:raw.responseStatus,truncated:raw.truncated,
    requestBody:displayBody(raw.requestBody,formType(raw.requestHeaders),allowed),
    responseBody:displayBody(raw.responseBody,formType(raw.responseHeaders),allowed,phonePaths),
  };
}
