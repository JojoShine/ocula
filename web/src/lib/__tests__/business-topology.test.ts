import { expect, it } from "vitest";
import { buildTopology, type TopologyData } from "../business-topology";

const data:TopologyData = {
  systems:[
    {id:"a",name:"Alpha",resources:["agent:1","monitor:1"],apis:152,risks:1,alerts:0,state:"监控正常"},
    {id:"b",name:"Beta",resources:["agent:1"],apis:1,risks:0,alerts:0,state:"数据不足"},
    {id:"c",name:"No links",resources:[],apis:0,risks:0,alerts:0,state:"数据不足"},
  ],
  apiGroups:[
    {businessId:"a",host:"demo.example",port:0,count:150,risks:1},
    {businessId:"a",host:"demo.example",port:443,count:2,risks:0},
    {businessId:"b",host:"demo.example",port:0,count:1,risks:0},
  ],
  resources:[
    {key:"agent:1",type:"探针",name:"shared",alerts:0,state:"正常"},
    {key:"monitor:1",type:"HTTPS",name:"health",alerts:0,state:"正常"},
    {key:"monitor:2",type:"ICMP",name:"other",alerts:0,state:"正常"},
  ],
};
it("keeps address/port groups distinct and connects a shared resource once to each owner",()=>{
  const [apis,systems,resources] = buildTopology(data,"");
  expect(apis).toHaveLength(2);
  expect(apis[0].owners).toEqual(["a","b"]);
  expect(apis[0].count).toBe(151);
  expect(resources.map(r=>r.key)).toEqual(["agent:1","monitor:1"]);
  expect(resources[0].owners).toEqual(["a","b"]);
  expect(systems).toHaveLength(3);
});
it("filters to one business without counting another business's endpoints or losing shared ownership",()=>{
  const [apis,systems,resources]=buildTopology(data,"b");
  expect(apis).toHaveLength(1);
  expect(apis[0].count).toBe(1);
  expect(apis[0].alerts).toBe(0);
  expect(resources).toHaveLength(1);
  expect(resources[0].owners).toEqual(["a","b"]);
  expect(systems[0].key).toBe("b");
  expect(buildTopology(data,"c").map(col=>col.length)).toEqual([0,1,0]);
});

it("displays inferred collectors without duplicating manually linked resources",()=>{
  const collector={key:"agent:1",name:"A",state:"正常",source:"入口映射",reason:"采集中"};
  const systems=data.systems.map(b=>({...b,collectors:[collector]}));
  const [,,resources]=buildTopology({...data,systems},"c");
  expect(resources).toMatchObject([{key:"agent:1",owners:["a","b","c"],type:"采集节点"}]);
  expect(systems[2].resources).toEqual([]);
});
