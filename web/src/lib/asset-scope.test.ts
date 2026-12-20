import { expect, it } from "vitest";
import { scopeInventory } from "./asset-scope";

const systems=[
  {id:"a",name:"Site",rules:[{host:"site.test"}]},
  {id:"b",name:"ERP",rules:[{host:"site.test",path:"/erp"}]},
];
const rows=["/erp/Login","/erp/profile","/erp-old/login","/erp/login"].map((normalizedPath,i)=>({
  id:String(i),logicalId:String(i),host:"site.test",observedPort:0,normalizedPath,businessId:i===3?"a":null
}));
it("matches business and literal path before paging without losing other business options",()=>{
  const result=scopeInventory(rows,systems,"b"," Login ");
  expect(result.rows.map(r=>r.id)).toEqual(["0"]);
  expect(result.businesses).toEqual([{id:"a",name:"Site"},{id:"b",name:"ERP"}]);
  expect(scopeInventory(rows,systems,"a","").rows.map(r=>r.id)).toEqual(["2","3"]);
  expect(scopeInventory(rows,systems,"missing","").rows).toHaveLength(0);
  expect(scopeInventory(rows,systems,"","%").rows).toHaveLength(0);
});
it("filters physical members before logical aggregation and keeps conflicts unassigned",()=>{
  const peers=rows.map(row=>({...row,logicalId:"shared"}));
  const conflict=[systems[1],{...systems[1],id:"c"}];
  expect(scopeInventory(peers,conflict,"unassigned","").rows.map(r=>r.id)).toEqual(["0","1","2"]);
  expect(scopeInventory(peers,systems,"b","").rows.map(r=>r.id)).toEqual(["0","1"]);
});
