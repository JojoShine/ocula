import {describe,expect,it} from "vitest";
import {availableItems} from "@/components/AppShell";
import {brief,coverage,feeds,initial,incidents,nodeFor,risks,routeFromHash,tabs,type DemoState} from "./experience";
import {graphSample,overview,services} from "./samples";

describe("interactive demo",()=>{
  it("covers every console destination and restricts hash navigation to the demo",()=>{
    expect([...tabs].sort()).toEqual(availableItems({},true).map(item=>item.id).sort());
    for(const tab of tabs) expect(routeFromHash("#"+tab)).toEqual({tab,id:""});
    expect(routeFromHash("#facts/members")).toEqual({tab:"facts",id:"members"});
    expect(routeFromHash("#unknown/..")).toEqual({tab:"health",id:""});
    for(const s of services)expect(nodeFor(s.id).scope).toContain(s.name);
  });
  it("keeps failed login attempts out of vulnerabilities and links every example to its graph",()=>{
    const rows=risks(initial);
    expect(brief(initial).categories).toEqual({confirmed:1,potential:1,data:1,hardening:1,attack:2,vulnerabilities:2});
    expect(rows.find(r=>r.id==="payments")).toMatchObject({http:200,category:"attack",response:{success:false}});
    for(const risk of rows){
      const graph=graphSample.graph(new URLSearchParams({assetId:risk.id}),rows);
      expect(graph.nodes.find(n=>n.nodeType==="fact")?.meta.rawId).toBe(risk.id);
      expect(graph.edges).toHaveLength(graph.nodes.length-1);
    }
  });
  it("applies simulated decisions consistently without mutating the original examples",()=>{
    const after:DemoState={...initial,decisions:{...initial.decisions,orders:"fixed",members:"false_positive"}};
    expect(brief(after).categories).toMatchObject({vulnerabilities:1,potential:0,data:0});
    const rows=risks(after);
    expect(rows.filter(r=>r.status==="open").map(r=>r.id)).toEqual(["delivery"]);
    expect(overview(rows).statusBreakdown).toMatchObject({confirmed:1,open:1,fixed:1,false_positive:1,observing:2});
    const {inventory,health}=coverage(after);
    expect(inventory.apiGroups.filter(g=>g.risks).map(g=>g.businessId).sort()).toEqual(["delivery","support"]);
    expect(health.systems.filter(s=>s.risks)).toHaveLength(2);
    const q=new URLSearchParams({assetId:"orders",status:"active"});
    expect(graphSample.graph(q,rows).nodes.some(n=>n.nodeType==="fact")).toBe(false);
    q.delete("status");
    expect(graphSample.graph(q,rows).nodes.some(n=>n.nodeType==="fact")).toBe(true);
    expect(brief(initial).categories.vulnerabilities).toBe(2);
  });
  it("closes only the incident attached to the ignored external group",()=>{
    for(const source of feeds.filter(f=>f.id!=="probe")){
      const linked={...initial,flags:{["linked_"+source.id]:true}};
      expect(brief(linked)).toMatchObject({total:4,pendingExternal:1});
      const dismissed={...linked,flags:{...linked.flags,["ignored_"+source.id]:true}};
      expect(brief(dismissed)).toMatchObject({total:3,pendingExternal:1});
      expect(incidents(dismissed).filter(r=>r.stage==="closed").map(t=>t.id)).toEqual([source.service.id]);
      expect(brief(dismissed).categories.attack).toBe(2);
    }
    expect(brief(initial)).toMatchObject({total:3,pendingExternal:2});
  });
});
