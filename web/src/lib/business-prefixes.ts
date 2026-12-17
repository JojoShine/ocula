import { createHash } from "node:crypto";
import { businessRule, type BusinessRule, type PrefixSuggestion } from "./business";

type Endpoint = {
  logicalId:string; host:string; normalizedPath:string; method:string; routeScope:number;
  businessId:string|null; hitCount:number;
};
const shared = /^(?:api|apis|gateway|rest|services?|openapi|v\d+(?:\.\d+)*)$/i;
const noise = /^(?:static|assets|images?|css|js|fonts|dist|www|web|shared|public|config|cgi-bin|vendor|wp-admin|wp-content|actuator|health|metrics|swagger|docs)$/i;
const channel = /^(?:wx|app|h5|miniapp|mobile|web|pc|admin)$/i;
const within = (path:string,root:string)=>path===root || path.startsWith(root+"/");

export function suggestPrefixes(endpoints:Endpoint[], rules:BusinessRule[]):PrefixSuggestion[] {
  const result:PrefixSuggestion[]=[];
  const hosts=new Map<string,Endpoint[]>();
  for (const e of endpoints) {
    if (e.businessId) continue;
    const rows=hosts.get(e.host)??[];
    rows.push(e);
    hosts.set(e.host,rows);
  }

  function descend(rows:Endpoint[], existing:BusinessRule[], parent:string, depth:number) {
    if (depth>4) return;
    const children=new Map<string,Endpoint[]>();
    for (const row of rows) {
      const part=row.normalizedPath.split("/",depth+1)[depth];
      if (!part || (!shared.test(part) && !/^[a-z][a-z0-9_-]{0,63}$/i.test(part))) continue;
      if (noise.test(part) && !(parent && channel.test(part))) continue;
      const bucket=children.get(part)??[];
      bucket.push(row);
      children.set(part,bucket);
    }
    for (const [part,bucket] of children) {
      if (bucket.length<2) continue;
      const path=parent+"/"+part;
      if (shared.test(part)) {
        descend(bucket,existing,path,depth+1);
        continue;
      }
      // A shared entry can front several applications, e.g. /city/wx and /city/app.
      const branches=new Map<string,Set<string>>();
      const ports=new Map<number,Endpoint[]>();
      for (const e of bucket) {
        const child=e.normalizedPath.split("/")[depth+1];
        if (child && !shared.test(child) && /^[a-z][a-z0-9_-]*$/i.test(child)) {
          const ids=branches.get(child)??new Set<string>();
          ids.add(e.logicalId);
          branches.set(child,ids);
        }
        // Mapped listeners belong to one logical API. Zero indicates no recorded port.
        const port=Math.max(0,e.routeScope);
        const members=ports.get(port)??[];
        members.push(e);
        ports.set(port,members);
      }
      const nested=existing.some(r=>r.path?.startsWith(path+"/"));
      const channels=[...branches.keys()].filter(k=>channel.test(k)).length;
      const repeated=[...branches.values()].filter(ids=>ids.size>=2).length;
      if (nested || channels>=2 || (depth===1 && repeated>=3 && !/[-_](server|api|service)$/i.test(part))) {
        descend(bucket,existing,path,depth+1);
        continue;
      }
      for (const [port,members] of ports) {
        // Never propose an unrestricted rule across unrelated listeners or an existing assignment.
        if (!port && ports.size>1) continue;
        if (existing.some(r=>(!r.port || !port || r.port===port) && (!r.path || within(path,r.path)))) continue;
        const parsed=businessRule.safeParse({host:members[0].host,path,...(port?{port}:{})});
        if (!parsed.success || parsed.data.host!==members[0].host) continue;
        const ids=new Set(members.map(e=>e.logicalId));
        if (ids.size<2) continue;
        const examples=[...new Set(members.map(e=>e.method+" "+e.normalizedPath))].slice(0,2);
        const key=createHash("sha256").update(JSON.stringify([parsed.data,[...ids].sort()])).digest("hex");
        result.push({key,rule:parsed.data,count:ids.size,examples,hits:members.reduce((n,e)=>n+e.hitCount,0)});
      }
    }
  }
  for (const [host,rows] of hosts) {
    descend(rows,rules.filter(r=>!r.host || r.host===host),"",1);
  }
  return result.sort((a,b)=>b.count-a.count || b.hits-a.hits || a.key.localeCompare(b.key));
}
