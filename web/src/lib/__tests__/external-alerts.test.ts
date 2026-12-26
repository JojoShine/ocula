import {it,expect} from "vitest";
import {parseAlerts} from "../external-alerts";
const at="2026-01-01T00:00:00Z";
it("extracts only allowlisted metadata from native reports and mapped detections",()=>{
  const crowd={scenario:"team/example",start_at:at,events:[{meta:[{key:"target_fqdn",value:"api.example.org"},{key:"http_path",value:"/orders?data=private"}]}]};
  const fromCrowd=parseAlerts("crowdsec",JSON.stringify([crowd])).rows;
  expect(fromCrowd).toMatchObject([{ruleKey:crowd.scenario,host:"api.example.org",path:"/orders"}]);
  expect(JSON.stringify(fromCrowd)).not.toContain("private");
  const crs={transaction:{time_stamp:at,request:{method:"GET",uri:"/orders",headers:{Host:"api.example.org",Cookie:"private"}},
    response:{http_code:403},messages:[{details:{ruleId:"900001",severity:"2"}},{details:{ruleId:900002}},{message:"private"}]}};
  const audit=parseAlerts("crs",JSON.stringify(crs)).rows;
  expect(audit).toMatchObject([{ruleKey:"900001",level:"critical",httpStatus:403},{ruleKey:"900002"}]);
  expect(JSON.stringify(audit)).not.toContain("private");
  const report={site:[{alerts:[{pluginid:"10001",riskcode:"1",instances:[{uri:"https://api.example.org/orders?key=private",method:"GET"},{uri:"https://api.example.org/users"}]}]}]};
  const zap=parseAlerts("zap",JSON.stringify(report)).rows;
  expect(zap).toMatchObject([{host:"api.example.org",path:"/orders",level:"low"},{path:"/users"}]);
  expect(JSON.stringify(zap)).not.toContain("private");
  const eve={event_type:"alert",timestamp:at,alert:{signature_id:100,severity:1},dest_ip:"192.0.2.1",src_ip:"192.0.2.2"};
  expect(parseAlerts("suricata",[eve,{event_type:"flow"}].map(v=>JSON.stringify(v)).join("\n"))).toMatchObject({
    rows:[{ruleKey:"100",level:"high",host:"192.0.2.1"}],skipped:1});
  expect(parseAlerts("sigma",JSON.stringify({timestamp:at,rule_id:"example",level:"medium"})).rows).toMatchObject([{ruleKey:"example",level:"medium"}]);
});
it("rejects malformed, mixed and excessive batches without evaluating source data",()=>{
  const r={scenario:"example"};
  for(const input of ["{}", "[]", "test", JSON.stringify([r,{}]),JSON.stringify(Array(501).fill(r))])
    expect(()=>parseAlerts("crowdsec",input)).toThrow();
  expect(()=>parseAlerts("sigma",JSON.stringify({rule_id:"example",timestamp:"invalid"}))).toThrow();
});

it("retains only a safe location and bounded evidence counts from untrusted feeds",()=>{
  const message=(variable:string)=>({details:{ruleId:"941310",severity:"2",variable,data:"never-save"}});
  const crs={transaction:{messages:[message("ARGS:json.data.title"),message("ARGS:secretField"),message("REQUEST_COOKIES:session"),
    {details:{ruleId:"941310",match:"against variable 'ARGS:page' (Value: 'never-save')"}}]}};
  const alerts=parseAlerts("crs",JSON.stringify(crs)).rows;
  expect(alerts.map(a=>a.matchContext)).toEqual(["请求参数 · title","请求参数","请求 Cookie","请求参数 · page"]);
  expect(JSON.stringify(alerts)).not.toMatch(/secretField|session|never-save/);
  const crowd={scenario:"crowdsecurity/http-probing",batchPaths:12,source:{ip:"192.0.2.2"}};
  const row=parseAlerts("crowdsec",JSON.stringify(crowd)).rows[0];
  expect(row.matchContext).toContain("12 个不同路径");
  expect(row.host).toBeNull();
  const other=parseAlerts("crowdsec",JSON.stringify({...crowd,batchPaths:"secret"})).rows[0];
  expect(other.matchContext).toBeNull();
  expect(other.id).toBe(row.id);
});
it("scores distinct CRS rules per transaction and direction without storing match values",()=>{
  const hit=(ruleId:string,severity:string)=>({details:{ruleId,severity,variable:"ARGS:title",match:"private"}});
  const parsed=parseAlerts("crs",JSON.stringify({transaction:{unique_id:"test",messages:[
    hit("942100","2"),hit("942100","2"),hit("942110","3"),hit("951100","4"),hit("949110","2")
  ]}}));
  expect(parsed.rows.map(r=>r.ruleKey)).toEqual(["942100","942110","951100"]);
  expect(parsed.rows[0].matchContext).toContain("请求 2 条规则 · 参考分 9");
  expect(parsed.rows[2].matchContext).toContain("响应 1 条规则 · 参考分 3");
  expect(JSON.stringify(parsed.rows)).not.toContain("private");
});
