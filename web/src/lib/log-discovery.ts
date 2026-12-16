import { z } from "zod";
import { candidate, service, serviceNames, type LogSourceCandidate } from "./agent-log-sources";
import { parseAssetAuthority } from "./asset-host";
import { assignEndpoint, businessRule } from "./business";

export const discovery = z.object({
  at:z.number().int().positive(),
  candidates:z.array(candidate.extend({bytesPerMinute:z.number().nonnegative().optional()})).max(40),
  services:z.array(service).max(48),
  mailAt:z.number().int().optional(),
  attempts:z.number().int().nonnegative().optional(),
  changes:z.array(z.string().max(4200)).max(80),
});
type Discovery=z.infer<typeof discovery>;
type System={id:string;name:string;rules:unknown;agents:{id:string}[];accessUrl:string|null};

export function serviceLabel(s:Discovery["services"][number]) {
  return serviceNames[s.service]+(s.port?" · "+s.port:"");
}

export function snapshot(previous:unknown, files:LogSourceCandidate[], services:Discovery["services"], at:number):Discovery {
  const old=discovery.safeParse(previous).data;
  const changes=new Set(old?.changes);
  if (old) {
    const before=new Set(old.services.map(serviceLabel));
    for(const label of services.map(serviceLabel)) if(!before.has(label)) changes.add("新增服务 "+label);
    for(const file of files) if(!old.candidates.some(c=>c.path===file.path)) changes.add("新增路径 "+file.path);
    for(const file of old.candidates) if(!files.some(c=>c.path===file.path)) changes.add("路径消失 "+file.path);
  }
  const candidates=files.map(file=>{
    const prior=old?.candidates.find(c=>c.path===file.path);
    if (!old || prior?.size===undefined || file.size===undefined || at<=old.at || file.size<prior.size) return file;
    return {...file,bytesPerMinute:Math.round((file.size-prior.size)*60000/(at-old.at))};
  });
  const added=changes.size>(old?.changes.length??0);
  return {at,candidates,services,changes:Array.from(changes).slice(-80),
    ...(added?{mailAt:at}:old?.mailAt?{mailAt:old.mailAt,attempts:old.attempts??0}:{})};

}

export function recommend(view:Discovery, systems:System[], now=Date.now()) {
  const rules=systems.map(s=>({id:s.id,rules:businessRule.array().safeParse(s.rules).data??[]}));
  const bound=systems.filter(s=>s.agents.length>0);
  return view.candidates.map(file=>{
    const authority=parseAssetAuthority(file.host??"");
    const host=authority?.host??"";
    const observedPort=authority?.port || file.port || 0;
    const match=assignEndpoint({host,observedPort,normalizedPath:"",businessId:null},rules);
    const evidence:string[]=[];
    let business=systems.find(s=>s.id===match.id)?.name;
    if (business) evidence.push("业务规则匹配");
    else if (match.reason==="规则冲突") evidence.push("业务规则冲突");
    else {
      const byUrl=systems.filter(s=>{
        if(!host || !s.accessUrl || !URL.canParse(s.accessUrl)) return false;
        const url=new URL(s.accessUrl);
        return url.hostname===host && (!observedPort || Number(url.port || (url.protocol==="https:"?443:80))===observedPort);
      });
      if (byUrl.length===1) {business=byUrl[0].name;evidence.push("业务入口匹配");}
      else if (byUrl.length>1) evidence.push("多个业务共用入口");
      else if (bound.length===1) {business=bound[0].name;evidence.push("Agent 关联业务");}
    }
    const v=file.verification;
    const verified=v?.status==="verified" && v.matchedLines>0 && v.matchedLines===v.sampledLines;
    const age=now-Date.parse(file.modifiedAt);
    const recent=age>=-60000 && age<15*60000;
    const growing=(file.bytesPerMinute??0)>0;
    if (file.writing) evidence.push("进程写入句柄");
    if (file.mounted) evidence.push("容器挂载映射");
    if (recent) evidence.push("近期更新");
    if (file.bytesPerMinute!==undefined) evidence.push(file.bytesPerMinute.toLocaleString("zh-CN")+" B/分钟");
    const score=(verified?55:v?.matchedLines?20:0)+(file.writing?10:0)+(recent?12:0)+(growing?10:0)
      +(business?8:0)+(file.source!=="common_path"?5:0);
    const confidence=!verified?"低":score>=75?"高":"中";
    return {...file,score,confidence,evidence,business};
  }).sort((a,b)=>b.score-a.score || Date.parse(b.modifiedAt)-Date.parse(a.modifiedAt));
}

export type LogDiscoveryView=Omit<Discovery,"candidates">&{candidates:ReturnType<typeof recommend>};
