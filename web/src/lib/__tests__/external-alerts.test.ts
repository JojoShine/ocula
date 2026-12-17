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
