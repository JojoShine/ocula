import type { BusinessRule, Resource } from "./business";

export function parseEntry(value:string) {
  const text = value.trim();
  if (!/^https?:\/\/[^/]/i.test(text) || /[?#\\\s*\x00-\x1f]|^https?:\/\/[^/]*@|\/(?:\.|%2e){1,2}(?:\/|$)/i.test(text)) return null;
  let url:URL;
  try { url=new URL(text); } catch { return null; }
  const host=url.hostname.replace(/\.$/,"");
  if (!host.includes(".") || host.endsWith(".localhost") || host.startsWith("127.") || host==="0.0.0.0" ||
    host.length>253 || host.split(".").some(p=>!(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)))) return null;
  url.hostname=host;
  const path=url.pathname;
  if (path.startsWith("//") || path.length>512 || url.port==="0") return null;
  const kind=url.protocol==="https:"?"https":"http";
  const port=Number(url.port || (kind==="https"?443:80));
  // Standard ports are often absent in the captured Host header.
  const rule:BusinessRule={host};
  if (url.port) rule.port=port;
  if (path!=="/") rule.path=path.replace(/\/+$/,"");
  return {host,port,path,kind,rule,url:url.href};
}

export function deploymentHosts(resources:Resource[]) {
  const hosts=new Map<string,{name:string;keys:string[]}>();
  for (const r of resources) {
    if (r.type!=="探针" && r.type!=="SSH") continue;
    const key=r.host?.toLowerCase()||r.key;
    const host=hosts.get(key)??{name:r.host||r.name,keys:[] as string[]};
    host.keys.push(r.key);
    hosts.set(key,host);
  }
  return [...hosts.values()];
}

export function recommend(resources:Resource[],selected:string[],entry:ReturnType<typeof parseEntry>,systems:{resources:string[]}[],includeEntry=true) {
  const hosts=deploymentHosts(resources);
  const chosen=hosts.filter(h=>h.keys.some(k=>selected.includes(k)));
  return resources.filter(r=>{
    if (!r.key.startsWith("monitor:") || r.paused) return false;
    if (r.type==="TCP") return entry && entry.host===r.host && entry.port===r.port;
    if (r.type==="HTTP" || r.type==="HTTPS") return includeEntry && entry && entry.host===r.host && entry.port===r.port &&
      entry.kind.toUpperCase()===r.type && entry.path===r.path;
    if (chosen.some(h=>h.name.toLowerCase()===r.host)) return true;
    // An SNMP management address may differ from the service address. Require both a name match and unambiguous prior links.
    if (!r.type.startsWith("SNMP")) return false;
    const linked=systems.filter(b=>b.resources.includes(r.key));
    const owners=hosts.filter(h=>linked.some(b=>h.keys.some(k=>b.resources.includes(k))));
    return owners.length===1 && chosen.includes(owners[0]) && r.label?.startsWith(owners[0].name+" ");
  }).map(r=>r.key);
}

export function suggestCheck(accessUrl:string|null,rules:BusinessRule[]) {
  const entry = accessUrl && parseEntry(accessUrl);
  if (entry) return {url:entry.url,inferred:false};
  const [rule] = rules;
  if (rules.length!==1 || !rule.host || !rule.path || /[{}:]/.test(rule.path) ||
    (rule.port && ![80,443].includes(rule.port))) return null;
  const guess = parseEntry((rule.port===80?"http":"https")+"://"+rule.host+rule.path+"/");
  return guess ? {url:guess.url,inferred:true} : null;
}
