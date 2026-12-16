import { expect, it } from "vitest";
import type { Resource } from "../business";
import { parseEntry, recommend, deploymentHosts, suggestCheck } from "../business-setup";

const site = "demo.example";
const entry = parseEntry("https://demo.example/app/")!;
const resource = (key:string,type:string,host=site,port=0,path=""):Resource=>
  ({key,type,host,port,path,name:host,state:"正常",alerts:0});
const resources = [
  resource("agent:a","探针"),resource("monitor:a","ICMP"),resource("monitor:b","TCP",site,443),
  resource("monitor:c","HTTPS",site,443,"/other"),resource("monitor:d","HTTPS",site,443,"/app/"),
  {...resource("monitor:e","SNMPv3","10.0.0.1"),label:site+" 主网卡"},
  resource("monitor:f","ICMP","other.example"),{...resource("monitor:g","SNMPv3"),paused:true},
];
const existing = [{resources:["agent:a","monitor:e"]}];

it("keeps the exact check URL but normalizes the API directory and tolerates missing default ports",()=>{
  expect(entry).toMatchObject({host:site,port:443,kind:"https",path:"/app/",rule:{host:site,path:"/app"}});
  expect(entry.rule.port).toBeUndefined();
  expect(parseEntry("http://demo.example:8080/")?.rule).toEqual({host:site,port:8080});
  expect(parseEntry("https://demo.example")?.rule).toEqual({host:site});
});
it("rejects credentials, ambiguous paths, non-web schemes and parameters",()=>{
  for(const value of ["",site,"mailto:user@example.org","https://user@demo.example","https://demo.example/../","https://demo.example/?x","https://demo.example/app#s","https://demo.example//app","https://demo.example/ab*","https://demo.example:0/"])
    expect(parseEntry(value)).toBeNull();
});
it("chooses one host, its verified network resources and exact entry, never another web app",()=>{
  const hosts=deploymentHosts(resources);
  expect(hosts).toHaveLength(1);
  expect(recommend(resources,hosts[0].keys,entry,existing)).toEqual(["monitor:a","monitor:b","monitor:d","monitor:e"]);
  expect(recommend(resources,hosts[0].keys,entry,existing,false)).toEqual(["monitor:a","monitor:b","monitor:e"]);
  expect(recommend(resources,[],entry,existing)).toEqual(["monitor:b","monitor:d"]);
  expect(recommend(resources,hosts[0].keys,null,[])).toEqual(["monitor:a"]);
});
it("groups co-located SSH and probe sources, keeps other hosts and ambiguous aliases separate",()=>{
  const all = [...resources,resource("ssh:a","SSH"),resource("ssh:b","SSH","other.example")];
  expect(deploymentHosts(all).map(h=>h.keys)).toEqual([["agent:a","ssh:a"],["ssh:b"]]);
  expect(recommend(all,["ssh:b"],null,existing)).toEqual(["monitor:f"]);
  expect(recommend(all,["agent:a"],null,[...existing,{resources:["ssh:b","monitor:e"]}])).toEqual(["monitor:a"]);
});

it("prefers saved entries and only suggests unambiguous application directories",()=>{
  const rule={host:site,path:"/app"};
  expect(suggestCheck("https://demo.example/custom",[rule])).toEqual({url:"https://demo.example/custom",inferred:false});
  expect(suggestCheck(null,[rule])).toEqual({url:"https://demo.example/app/",inferred:true});
  for(const rules of [[],[rule,rule],[{host:site}],[{path:"/app"}],[{...rule,port:8080}],[{...rule,path:"/users/{id}"}]]) {
    expect(suggestCheck(null,rules)).toBeNull();
  }
});
