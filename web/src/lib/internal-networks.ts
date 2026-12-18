import { BlockList, isIP } from "node:net";
import { isInternal } from "./traffic-class";

// Custom networks belong to the deployment, never to shared IP defaults.
export function configuredNetworks(entries:string){
  const ranges=new BlockList();
  for(const item of entries.split(",").map(s=>s.trim()).filter(Boolean)){
    const [address,prefix,...extra]=item.split("/");
    const family=isIP(address);
    if(!family || extra.length || address.includes("%"))throw new Error("OCULA_INTERNAL_IPS 中的地址无效");
    const type=family===4?"ipv4":"ipv6";
    if(prefix===undefined)ranges.addAddress(address,type);
    else {
      if(!/^[1-9]\d{0,2}$/.test(prefix)|| Number(prefix)>(family===4?32:128))
        throw new Error("OCULA_INTERNAL_IPS 中的网段长度无效");
      ranges.addSubnet(address,Number(prefix),type);
    }
  }
  return (ip:string)=>{
    const family=isIP(ip);
    return !!family && ranges.check(ip,family===4?"ipv4":"ipv6");
  };
}

let cached:{config:string;match:(ip:string)=>boolean}|undefined;
export function internalHost(ip:string){
  const config=process.env.OCULA_INTERNAL_IPS??"";
  if(!cached || cached.config!==config) cached={config,match:configuredNetworks(config)};
  return isInternal(ip)||cached.match(ip);
}
