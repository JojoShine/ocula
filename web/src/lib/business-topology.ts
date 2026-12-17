import type { Business, Inventory } from "./business";

export type TopologyData = Pick<Inventory,"apiGroups"|"resources"> & {
  systems:Pick<Business,"id"|"name"|"state"|"risks"|"alerts"|"apis"|"resources"|"collectors">[];
};
export type TopologyNode = {
  key:string; owners:string[]; title:string; type:string; state:string; alerts:number;
  count?:number; summary:string; detail:string;
};

export function linkedResourceKeys(b:Pick<Business,"resources"|"collectors">) {
  return [...new Set([...b.resources,...(b.collectors??[]).map(c=>c.key)])];
}

export function buildTopology(data:TopologyData,filter:string):TopologyNode[][] {
  const apis = new Map<string,TopologyNode>();
  for (const g of data.apiGroups) {
    if (filter && filter!==g.businessId) continue;
    const key = "api:"+g.host+":"+g.port;
    const node = apis.get(key) ?? {
      key,owners:[] as string[],title:g.host+(g.port?":"+g.port:""),type:"API",state:"",
      detail:g.port?"端口 "+g.port:"端口未记录",count:0,alerts:0,summary:"",
    };
    node.owners.push(g.businessId);
    node.count=(node.count??0)+g.count;
    node.alerts+=g.risks;
    node.summary=node.count+" 个 API · "+(node.alerts?node.alerts+" 条风险":node.detail);
    apis.set(key,node);
  }
  const owners = new Map<string,string[]>();
  const inventory = new Map(data.resources.map(r=>[r.key,r]));
  for (const b of data.systems) for (const c of b.collectors??[]) {
    inventory.set(c.key,{key:c.key,name:c.name,state:c.state,type:"采集节点",alerts:inventory.get(c.key)?.alerts??0});
  }
  for (const b of data.systems) for (const key of linkedResourceKeys(b)) {
    const ids = owners.get(key)??[];
    ids.push(b.id);
    owners.set(key,ids);
  }
  const systems = data.systems.filter(b=>!filter || b.id===filter).map(b=>({
    key:b.id,owners:[b.id],title:b.name,type:"业务",state:b.state,alerts:b.alerts,
    summary:b.apis+" 个 API · "+linkedResourceKeys(b).length+" 项资源",detail:b.risks+" 条风险 · "+b.alerts+" 条告警",
  }));
  const resources = [...inventory.values()].flatMap(r=>{
    const ids = owners.get(r.key);
    if (!ids || (filter && !ids.includes(filter))) return [];
    const shared = ids.length>1 ? " · "+ids.length+" 个业务共享" : "";
    return [{key:r.key,owners:ids,title:r.name.split(" · ")[0],type:r.type,state:r.state,alerts:r.alerts,
      summary:r.type+shared+(r.alerts?" · "+r.alerts+" 条告警":""),detail:r.name}];
  });
  return [[...apis.values()],systems,resources];
}
