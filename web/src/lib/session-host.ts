import { isIP } from "node:net";
import { internalHost } from "./internal-networks";
import { ipProfile } from "./ip-location";
import type { SessionRow } from "./network-sessions";

// Only dedicated bindings verified by the deployment belong here. DNS, proxy headers
// and shared egress addresses cannot establish ownership of an interface.
export function sessionHost(agentId:string,locals:Set<string>,config=process.env.OCULA_NODE_IP_MAP??"") {
  const aliases=new Map<string,string>();
  const owners=new Map<string,string>();
  for(const entry of config.split(",")){
    const [id,local,external,...rest]=entry.trim().split("=");
    if(!id||!local||!external||rest.length||!isIP(local)||!isIP(external)||local.includes("%")||external.includes("%")||
      !internalHost(local)||internalHost(external))continue;
    const owner=id+"="+local;
    owners.set(external,owners.has(external)&&owners.get(external)!==owner?"":owner);
    if(id===agentId && locals.has(local))aliases.set(local,aliases.has(local)&&aliases.get(local)!==external?"":external);
  }
  const self=new Set(locals);
  for(const [ip,external] of aliases){
    if(!external||owners.get(external)!==agentId+"="+ip)aliases.delete(ip);
    else self.add(external);
  }
  return {aliases,isSelf:(ip:string)=>self.has(ip)||ip==="::1"||ip.startsWith("127.")};
}

const providers:[RegExp,string][]=[
  [/阿里|aliyun|alibaba cloud|alicloud/i,"阿里云"],
  [/腾讯云|^腾讯$|tencent cloud/i,"腾讯云"],
  [/华为云|huaweicloud|huawei cloud/i,"华为云"],
  [/amazon web services|amazon technologies|amazon data services|amazon\.com|^aws$/i,"AWS"],
  [/microsoft azure|^azure$/i,"Azure"],
  [/google cloud/i,"Google Cloud"],
  [/cloudflare/i,"Cloudflare"],
  [/digitalocean/i,"DigitalOcean"],
  [/百度云|baidu cloud/i,"百度智能云"],
  [/火山引擎|volcengine/i,"火山引擎"],
];

export async function sessionProfiles(rows:SessionRow[]){
  const ips=new Set<string>();
  for(const r of rows){
    if(!r.internal&&!r.self)ips.add(r.remote);
    if(r.publicIp)ips.add(r.publicIp);
    else if(!internalHost(r.local))ips.add(r.local);
  }
  return Object.fromEntries(await Promise.all([...ips].map(async ip=>{
    const profile=await ipProfile(ip);
    const provider=providers.find(([pattern])=>pattern.test(profile.isp??""))?.[1];
    return [ip,{...profile,provider}] as const;
  })));
}
