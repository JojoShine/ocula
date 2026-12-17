import { isIP } from "node:net";
import { collectionHealth } from "./agent-management";
import { moduleStatus } from "./agent-policy";
import type { Business, Collector } from "./business";

type Node = {
  id:string; name:string; status:string; mode:string; lastHeartbeatAt:Date|null;
  statsJson:Record<string,unknown>|null;
};

export function trafficCollector(node:Node, now:number):Collector {
  const {statsJson, lastHeartbeatAt} = node;
  const online = !!lastHeartbeatAt && +lastHeartbeatAt<=now && now- +lastHeartbeatAt<=120000;
  let {state,reason} = collectionHealth({...node,online},now);
  if (state==="正常" && node.mode==="unified") {
    const applied = moduleStatus.safeParse(statsJson?.modules).data?.applied;
    if (!applied?.network && !applied?.logs) {
      state="未采集";
      reason="未开启旁路或日志采集";
    } else if (applied.logs && Array.isArray(statsJson?.logCollections) &&
      statsJson.logCollections.some((log:unknown)=>!log || typeof log!=="object" || !("state" in log) || log.state!=="collecting")) {
      state="需关注";
      reason="部分日志源未正常采集";
    }
  }
  return {key:"agent:"+node.id,name:node.name,state,reason};
}

type EndpointSources = {businessId:string; host:string; observed?:string[]|null; routed?:string[]|null};

export function linkCollectors(systems:Business[], nodes:Collector[], endpoints:Iterable<EndpointSources>) {
  const byKey = new Map(nodes.map(n=>[n.key,n]));
  const byIP = new Map<string,string|null>();
  for (const node of nodes) {
    // Only an unambiguous IP label can identify a historical IP-only asset.
    const host=node.name.split(" · ")[0].trim();
    if (isIP(host)) byIP.set(host,byIP.has(host)?null:node.key);
  }
  const sources = new Map(systems.map(s=>[s.id,new Map<string,string>()]));
  for (const s of systems) for (const key of s.resources) {
    if (key.startsWith("agent:")) sources.get(s.id)?.set(key,"手动关联");
  }
  for (const e of endpoints) {
    const keys=sources.get(e.businessId);
    if (!keys) continue;
    for (const id of e.observed??[]) keys.set("agent:"+id,"近 24 小时流量");
    for (const id of e.routed??[]) if (!keys.has("agent:"+id)) keys.set("agent:"+id,"入口映射");
    if (!e.observed?.length && !e.routed?.length) {
      const key=byIP.get(e.host);
      if (key && !keys.has(key)) keys.set(key,"资产 IP 匹配");
    }
  }
  for (const s of systems) {
    s.collectors=Array.from(sources.get(s.id)??[],([key,source])=>({
      ...(byKey.get(key)??{key,name:"不可用节点",state:"不可用",reason:"节点已移除或停用"}),source,
    }));
  }
}
