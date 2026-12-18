import { describe, expect, it } from "vitest";
import { healthPage } from "@/lib/business-health";
import { behavior, demoSecurity, findings, graphSample, health, network, services } from "./samples";

describe("public demo",()=>{
  it("explains the same business states as the workbench",()=>{
    const page=healthPage(health,1,10,"需处理","");
    expect(page.counts).toEqual({"全部业务":6,"需处理":2,"业务故障":0,"运行异常":1,"运行正常":5,"监控不完整":0,"业务空闲":0});
    expect(page.trend.slice(-5).reduce((sum,p)=>sum+p.requests,0)).toBe(page.traffic.requests);
    expect(page.trend.slice(-5).reduce((sum,p)=>sum+p.failures,0)).toBe(page.traffic.failures);
    expect(page.errors.map(row=>row.name)).toEqual(["订单中心"]);
    for(const point of page.trend) {
      expect(point.success+point.clientErrors+point.redirect+point.failures).toBe(point.known);
      expect(point.sensitive).toBeLessThanOrEqual(point.success);
    }
    const summary=demoSecurity();
    expect(summary.attackHours).toHaveLength(24);
    expect(summary.attackHours.reduce((sum,h)=>sum+h.attempts,0)).toBe(summary.attacks-summary.blocked-summary.impacts);
    expect(page.top[0].name).toBe("商品目录");
    expect(page.systems[0]).toMatchObject({name:"订单中心",abnormalWindows:2});
    expect(healthPage(health,1,10,"运行正常","客服").systems[0].current.known).toBe(35);
  });
  it("links synthetic behavior events to the correct facts and filters their graphs",()=>{
    for(const f of findings){
      const q=new URLSearchParams({days:"7",q:f.service.host,endpointId:f.service.id});
      const list=behavior.list(q).endpoints;
      const detail=behavior.detail(q);
      expect(list).toHaveLength(1);
      expect(list[0].requests).toBe(detail.requests);
      expect(detail.events[0].factId).toBe(f.service.id);
      const graph=graphSample.graph(new URLSearchParams({dataType:f.dataType}));
      expect(graph.nodes).toHaveLength(5);
      expect(graph.nodes.find(n=>n.nodeType==="fact")?.meta.rawId).toBe(f.service.id);
      for(const edge of graph.edges){
        expect(graph.nodes.map(n=>n.id)).toEqual(expect.arrayContaining([edge.source,edge.target]));
      }
    }
  });
  it("uses example domains and covers each traffic window without gaps",()=>{
    expect(services.every(s=>s.host.endsWith(".example.com"))).toBe(true);
    for(const hours of [1,24,168]){
      const result=network(hours);
      expect(result.points.length*result.step).toBe(hours*3600000);
      expect(result.points[0].time).toBe(result.end-hours*3600000);
    }
  });
});
