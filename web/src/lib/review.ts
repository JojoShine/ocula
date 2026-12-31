import {windowsAlertKeys} from "./host-security";
export const reviewActions={confirm:"确认风险",fix:"安排整改",accept:"接受风险",ignore:"误报",close:"复核关闭",reopen:"重新研判",incident:"转事件"};
export const domains={web:"Web 攻击与探测",api:"API 滥用与数据安全",host:"主机与身份安全",network:"网络与外联安全",patch:"漏洞与配置"};
export const stages={pending:"待研判",watch:"观察中",fix:"待整改",linked:"已关联事件",done:"已处置"};
export const priorities=["低","中","高","紧急"];
export const intrusion=[...windowsAlertKeys,"sshFailures","sudoDenied","tempPid","passwdChanged","sudoersChanged","sshdChanged","cronChanged","rootKeysChanged"];
export function securitySignal(s:{kind:string;fingerprint:string}){
  return ["observation","external","risk","review"].includes(s.kind)||
    s.kind==="host"&&intrusion.includes(s.fingerprint.split(":").pop()!);
}
export type WebSource={ip:string;host:string;mode:"unverified"|"protected"|"nginx"|"both"};
export type Review={
  webSources?:WebSource[];
  probeSummary?:string;
  id:string;domain:keyof typeof domains;state:keyof typeof stages;target:string;title:string;
  first:number;last:number;count:number;priority:number;verdict:string;details:string[];origins:string[];
  sources:string[];links:string[];facts:string[];alerts:{id:string;agentId:string}[];history:string[];
  countLabel?:string;cveCount?:number;recommendation?:string;blocked?:number;related?:string[];revision?:string;
};
export type Probe={id:string;at:number;ip:string|null;basis:string;host:string;port:number;agent:string;
  path:string;status:number|null;blocked:boolean;request:string;rule:string;direct?:boolean};
export function probeGroups(rows:Probe[]){
  const groups=new Map<string,{events:Map<string,Probe>;last:number;trusted:boolean}>();
  const result=[];
  for(const row of rows.sort((a,b)=>a.at-b.at)){
    const trusted=!!row.ip&&!!row.agent&&["peer","proxy"].includes(row.basis);
    const key=JSON.stringify([row.host,row.port,row.agent,trusted?row.ip:row.request,row.rule]);
    let g=groups.get(key);
    if(!g||row.at-g.last>300000){
      g={events:new Map(),last:row.at,trusted};
      groups.set(key,g);
      result.push(g);
    }
    g.last=row.at;
    if(row.blocked||!g.events.has(row.request))g.events.set(row.request,row);
  }
  return result.map(g=>{
    const events=[...g.events.values()],paths=new Map<string,number>();
    let left=0,pending=false;
    for(const [i,event] of events.entries()){
      while(event.at-events[left].at>=300000){
        const path=events[left++].path,n=paths.get(path)!;
        if(n===1)paths.delete(path);else paths.set(path,n-1);
      }
      paths.set(event.path,(paths.get(event.path)??0)+1);
      if(paths.size>=5||i-left>=9)pending=true;
    }
    return {events,count:events.length,state:g.trusted&&pending?"pending" as const:"watch" as const,
      blocked:events.filter(e=>e.blocked).length,trusted:g.trusted};
  });
}

// Newest completed window first. Four earlier populated windows are the minimum reference.
export function frequency(path:string,counts:number[]){
  const prior=counts.slice(2).filter(Boolean).sort((a,b)=>a-b);
  if(prior.length<4)return false;
  const floor=/login|signin|auth/i.test(path)?20:/export|download/i.test(path)?10:100;
  const limit=Math.max(floor,prior[Math.floor(prior.length/2)]*3);
  return counts[0]>=limit&&counts[1]>=limit;
}
