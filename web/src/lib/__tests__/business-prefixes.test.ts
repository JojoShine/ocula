import {expect,it} from "vitest";
import {suggestPrefixes} from "../business-prefixes";

function api(path:string,host="demo.example",routeScope=0) {
  return {normalizedPath:path,logicalId:host+routeScope+path,host,routeScope,method:"GET",businessId:null,hitCount:1};
}
const pair=(prefix:string,host?:string,port?:number)=>["list","detail"].map(t=>api(prefix+"/"+t,host,port));

it("looks through gateways and versions, separating shared clients and business directories",()=>{
  const paths=["/api/v1/orders","/api/v1/invoices","/city/wx","/city/app","/portal/school","/portal/library","/portal/tax"];
  const rows=paths.flatMap(p=>pair(p));
  const suggestions=suggestPrefixes(rows,[]);
  expect(suggestions.map(s=>s.rule.path).sort()).toEqual(paths.sort());
  expect(suggestions.every(s=>s.count===2 && s.hits===2 && s.examples.length===2)).toBe(true);
  expect(suggestPrefixes(rows.reverse(),[]).map(s=>s.key)).toEqual(suggestions.map(s=>s.key));
});

it("skips static roots, placeholders, bare API/version prefixes, invalid hosts and singletons",()=>{
  const rows=["/static","/www","/api/{id}","/v1/123","/api","/api/v2","/v1/a.php","/config"].flatMap(p=>pair(p));
  expect(suggestPrefixes([...rows,api("/solo"),...pair("/valid","localhost")],[])).toEqual([]);
});

it("keeps distinct sites and port-specific services separate, counting each mapped API once",()=>{
  const mapped=pair("/orders","demo.example",-1);
  const rows=[...mapped,...mapped,...pair("/orders","other.example",8080),...pair("/orders","other.example",9000)];
  const suggestions=suggestPrefixes(rows,[]);
  expect(suggestions).toHaveLength(3);
  expect(suggestions[0]).toMatchObject({count:2,hits:4,rule:{host:"demo.example",path:"/orders"}});
  expect(suggestions[0].rule.port).toBeUndefined();
  expect(suggestions.slice(1).map(s=>s.rule.port).sort()).toEqual([8080,9000]);
  expect(suggestPrefixes([mapped[0],mapped[0]],[])).toEqual([]);
});

it("excludes manual ownership and conflicts and narrows suggestions beside existing child rules",()=>{
  const rows=[...pair("/portal/known"),...pair("/portal/school"),...pair("/other"),
    {...api("/portal/school/taken"),businessId:"manual"}];
  const rules=[{path:"/portal/known"},{path:"/other"},{path:"/other"}];
  expect(suggestPrefixes(rows,rules)).toMatchObject([{rule:{path:"/portal/school"},count:2}]);
  expect(suggestPrefixes(rows,[{host:"demo.example"}])).toEqual([]);
  expect(suggestPrefixes(rows,[{path:"/portal",port:8080},{path:"/other"}])).toEqual([]);
});
