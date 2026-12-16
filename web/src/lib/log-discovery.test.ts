import { expect,it } from "vitest";
import { snapshot, recommend } from "./log-discovery";
import type {LogSourceCandidate} from "./agent-log-sources";

const at=Date.now();
const file:LogSourceCandidate={path:"/orders/access.log",source:"process",service:"node",writing:true,host:"shop.example.test",port:8080,
  modifiedAt:new Date(at).toISOString(),size:1000,verification:{status:"verified",sampledLines:10,matchedLines:10,format:"json"}};
const services=[{service:"node" as const,port:8080}];
const systems=[{id:"a",name:"订单",rules:[{host:file.host,port:8080}],agents:[],accessUrl:null}];
it("tracks service and path changes without repeating activity alerts",()=>{
 const first=snapshot(null,[file],services,at);
 expect(first.changes).toHaveLength(0);
 const second=snapshot(first,[{...file,size:1600}],services,at+60000);
 expect(second.changes).toHaveLength(0);
 expect(second.candidates[0].bytesPerMinute).toEqual(600);
 const third=snapshot(second,[{...file,path:"/new.log"}],[...services,{service:"nginx",port:80}],at+120000);
 expect(third.changes).toHaveLength(3);
 expect(snapshot(third,third.candidates,third.services,at+130000).changes).toEqual(third.changes);
});
it("ranks HTTP evidence, avoids ambiguous assignments and excludes path-only rules",()=>{
 const view=snapshot(null,[{...file,path:"/empty",verification:{status:"empty",matchedLines:0,sampledLines:0}},file],services,at);
 const [top,last]=recommend(view,systems,at);
 expect(top).toMatchObject({path:file.path,confidence:"高",business:"订单"});
 expect(last.confidence).toBe("低");
 expect(recommend(view,[...systems,{...systems[0],id:"b"}],at)[0].business).toBeUndefined();
 expect(recommend(view,[{...systems[0],rules:[{path:"/a"}]}],at)[0].business).toBeUndefined();
});
