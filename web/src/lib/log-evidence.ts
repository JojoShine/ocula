import {randomUUID} from "node:crypto";
import {z} from "zod";
import {desiredPolicy} from "./agent-policy";
import {logLabels,serviceLabels} from "./host-security";
import {under} from "./proxy-routes";

export const metric=z.string().refine(key=>key==="sshFailures" || Object.hasOwn(logLabels,key) || Object.hasOwn(serviceLabels,key));
export const entry=z.object({
  source:z.string().min(1).max(128),ports:z.array(z.number().int().min(1).max(65535)).max(16).optional(),
  lines:z.array(z.string().max(3200)).min(1).max(8),hit:z.number().int().nonnegative(),
}).strict().refine(v=>v.hit<v.lines.length);
export const evidence=z.array(entry).max(5).nullable();
type Result=z.infer<typeof evidence>;
export function allowed(policy:unknown,key:string){
  const p=desiredPolicy(policy);
  return p.host && (key.startsWith("nginx")?p.nginxErrors:key.startsWith("docker")?p.dockerLogs:p.security);
}

// The waiting HTTP request owns the response. No log text in heartbeat stats or storage.
type Task={id:string;metric:string;finish:(result:Result|undefined)=>void};
const state=globalThis as typeof globalThis & {oculaLogRequests?:Map<string,Task>};
const waiting=state.oculaLogRequests??=new Map<string,Task>();
export function requestEvidence(agent:string,key:string,signal:AbortSignal){
  if(waiting.has(agent))return;
  return new Promise<Result|undefined>(resolve=>{
    const cancel=()=>finish(undefined);
    function finish(result:Result|undefined){
      clearTimeout(timer);
      signal.removeEventListener("abort",cancel);
      waiting.delete(agent);
      resolve(result);
    }
    const timer=setTimeout(cancel,45000);
    waiting.set(agent,{id:randomUUID(),metric:key,finish});
    if(signal.aborted)cancel();
    else signal.addEventListener("abort",cancel,{once:true});
  });
}
export function pendingEvidence(agent:string,policy:unknown){
  const task=waiting.get(agent);
  if(task && allowed(policy,task.metric))return {id:task.id,metric:task.metric};
}
export function deliverEvidence(agent:string,policy:unknown,id:string,items:Result){
  const task=waiting.get(agent);
  if(!task || task.id!==id || !allowed(policy,task.metric))return false;
  task.finish(items);
  return true;
}

type Route={port:number;host:string;publicPrefix:string;business:{name:string}};
export function associate(item:NonNullable<Result>[number],key:string,routes:Route[]){
  const line=item.lines[item.hit];
  const path=line.match(/, request: "[A-Z]+ (\/[^? "\s]*)/)?.[1];
  const host=line.match(/, host: "([^":]+)/)?.[1]?.toLowerCase();
  const upstream=line.match(/, upstream: "https?:\/\/[^/"]+?:(\d+)\//)?.[1];
  const matches=routes.filter(r=>key.startsWith("docker")?item.ports?.includes(r.port):
    key.startsWith("nginx") && (!host||r.host===host) && (!path||under(path,r.publicPrefix)) &&
    (!upstream || Number(upstream)===r.port) && (upstream || (path && host)));
  return [...new Set(matches.map(r=>r.business.name+" · "+r.host+r.publicPrefix+" → :"+r.port))];
}
