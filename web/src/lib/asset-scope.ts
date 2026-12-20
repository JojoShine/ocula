import { assignEndpoint, type BusinessRule } from "./business";

type Member=Parameters<typeof assignEndpoint>[0] & {id:string;logicalId:string};
type System={id:string;name:string;rules:BusinessRule[]};

export function scopeInventory<T extends Member>(members:T[],systems:System[],business:string,path:string){
  const used=new Set<string>();
  const needle=path.trim().toLowerCase();
  const rows=members.filter(member=>{
    const id=assignEndpoint(member,systems).id??"unassigned";
    used.add(id);
    return (!business||business===id) && member.normalizedPath.toLowerCase().includes(needle);
  });
  const businesses=systems.filter(s=>used.has(s.id)).map(({id,name})=>({id,name}));
  if(used.has("unassigned"))businesses.push({id:"unassigned",name:"未归属或规则冲突"});
  return {rows,businesses};
}
