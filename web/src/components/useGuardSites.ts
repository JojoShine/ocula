import {useSyncExternalStore} from "react";
import {apiFetch} from "@/lib/ui-types";
import type {Site} from "./IpGuardTab";

// A page can render the same source in many rows. Share one request and poll only while mounted.
const listeners=new Set<()=>void>();
export type GuardMark={host:string;ip:string;blocked:boolean};
type GuardState={sites:Site[];marks:GuardMark[]};
let state:GuardState|null|undefined;
let timer:ReturnType<typeof setTimeout>;
let request:AbortController|undefined;

export function readGuardSites(signal:AbortSignal){
  return apiFetch<GuardState>("/api/v1/ip-guard?sitesOnly=1",{cache:"no-store",signal});
}

// An IP target can be served by a named entry. Remember only this page's
// explicitly confirmed mapping, never a global default for unrelated hosts.
const chosenSites=new Map<string,string>();
export function rememberGuardSite(target:string,site:string){
  chosenSites.set(target.toLowerCase(),site);
}
export function preferredGuardSite(sites:Site[],target:string){
  const key=target.toLowerCase();
  return sites.find(s=>s.host===key)?.host??sites.find(s=>s.host===chosenSites.get(key))?.host??"";
}

export async function refreshGuardSites(){
  clearTimeout(timer);
  request?.abort();
  if(!listeners.size)return;
  request=new AbortController();
  const {signal}=request;
  try{
    const result=await readGuardSites(signal);
    if(signal.aborted)return;
    state=result;
  }catch{
    if(signal.aborted)return;
    state=null;
  }
  let delay=30000;
  for(const site of state?.sites??[])for(const entry of site.entries){
    if(!entry.until)continue;
    if(site.online&&!site.synced)delay=Math.min(delay,5000);
    delay=Math.min(delay,Math.max(1000,Date.parse(entry.until)-Date.now()));
  }
  timer=setTimeout(()=>{if(!document.hidden)void refreshGuardSites()},delay);
  listeners.forEach(fn=>fn());
}

function resume(){
  if(!document.hidden)void refreshGuardSites();
}
function subscribe(fn:()=>void){
  listeners.add(fn);
  if(listeners.size===1){
    document.addEventListener("visibilitychange",resume);
    window.addEventListener("focus",resume);
    void refreshGuardSites();
  }
  return ()=>{
    listeners.delete(fn);
    if(listeners.size)return;
    document.removeEventListener("visibilitychange",resume);
    window.removeEventListener("focus",resume);
    clearTimeout(timer);
    request?.abort();
    chosenSites.clear();
    state=undefined;
  };
}

export function useGuardSites(){
  return useSyncExternalStore(subscribe,()=>state,()=>undefined);
}
