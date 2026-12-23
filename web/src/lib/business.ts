import { z } from "zod";
import { parseAssetAuthority } from "./asset-host";

export const businessRule = z.object({
  host:z.string().trim().max(255).transform((value,ctx)=>{
    const parsed = parseAssetAuthority(value);
    if (!parsed || parsed.port || /\]:\d+$/.test(value) || /^[^:]+:\d+$/.test(value)) {
      ctx.addIssue({code:"custom",message:"请填写域名或 IP，端口单独设置"});
      return z.NEVER;
    }
    return parsed.host;
  }).optional(),
  port:z.number().int().min(1).max(65535).optional(),
  path:z.string().trim().max(512).transform(p=>p.replace(/\/\*\*$/,"").replace(/\/+$/,""))
    .pipe(z.string().regex(/^\/[^/?#*\s][^?#*\s]*$/)).optional(),
}).strict().refine(r=>!!(r.host || r.port || r.path),"请至少填写一个匹配条件");

export type BusinessRule = z.infer<typeof businessRule>;
type Matchable = {host:string;observedPort:number;normalizedPath:string;businessId:string|null};

export function assignEndpoint(e:Matchable, systems:{id:string;rules:BusinessRule[]}[]) {
  if (e.businessId) return {id:e.businessId,reason:"手动指定"};
  let id:string|null=null, best=0, conflict=false;
  for (const system of systems) {
    for (const rule of system.rules) {
      if (rule.host && rule.host!==e.host) continue;
      if (rule.port && rule.port!==e.observedPort) continue;
      if (rule.path && e.normalizedPath!==rule.path && !e.normalizedPath.startsWith(rule.path+"/")) continue;
      // Every additional constraint outranks even the longest allowed path.
      const score = [rule.host,rule.port,rule.path].filter(Boolean).length*1000+(rule.path?.length??0);
      if (score>best) {id=system.id;best=score;conflict=false;}
      else if (score===best && system.id!==id) conflict=true;
    }
  }
  return conflict ? {id:null,reason:"规则冲突"} : {id,reason:id?"规则匹配":"未匹配"};
}

export type Resource = {
  host?:string;port?:number;path?:string;paused?:boolean;label?:string;confirmedDown?:boolean;
  key:string;name:string;type:string;state:string;alerts:number;total?:number;success?:number;successMs?:number;
};
export type Collector = {
  key:string;name:string;state:string;reason:string;
};
export type Business = {
  defaultAssigneeId?:string|null;
  collectors?:(Collector & {source:string})[];
  activeChecks?:number;
  healthReasons?:string[];
  accessUrl:string|null;
  id:string;name:string;owner:string;unit:string;environment:string;importance:string;rules:BusinessRule[];
  resources:string[];apis:number;risks:number;alerts:number;state:string;total:number;success:number;
};
export type ApiGroup = {businessId:string;host:string;port:number;count:number;risks:number};
export type PrefixSuggestion = {
  key:string; rule:BusinessRule; count:number; hits:number; examples:string[];
};
export type Inventory = {
  suggestions?:{rows:PrefixSuggestion[];page:number;pageSize:number;total:number};
  links?:import("./diagnosis").CallEdge[];
  monitorHosts:string[];apiGroups:ApiGroup[];
  systems:Business[];resources:Resource[];unassigned:number;conflicts:number;count:number;
  rows:{id:string;host:string;method:string;normalizedPath:string;observedPort:number;
    memberIds?:string[];ports?:number[];assigned:string|null;reason:string;risks:number;hitCount:number}[];
  page:number;total:number;
};
