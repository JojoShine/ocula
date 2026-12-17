import {it,expect} from "vitest";
import {parseCatalog} from "../knowledge";
import {entryTopic,declaredService} from "../passive-topics";
import {matchesSignal,stage} from "../passive-analysis";
import {analyze} from "../behavior-rules";

it("never treats title similarity, unknown versions or weak evidence as a passive match",()=>{
  const row={id:"A",severity:"high",name:"示例错误信息泄露",product:"Demo"};
  const passive={ruleCode:"STACK_TRACE_LEAK",minEvidence:2,versions:["1.2.3"]};
  const parse=(extra:object)=>parseCatalog({format:"ocula.knowledge.v1",source:"example",sourceVersion:"1",entries:[{...row,...extra}]}).entries[0];
  const signal={code:passive.ruleCode,serviceName:"Demo@1.2.3",count:2};
  expect(entryTopic(row)).toBe("diagnostic");
  expect(matchesSignal(parse({}),signal)).toBe(false);
  for(const serviceName of [null,"Demo","Demo@1.2.30","Other@1.2.3"])expect(matchesSignal(parse({passive}),{...signal,serviceName})).toBe(false);
  expect(matchesSignal(parse({passive}),{...signal,count:1})).toBe(false);
  expect(matchesSignal(parse({passive}),signal)).toBe(true);
  for(const bad of [{versions:["*"]},{minEvidence:0},{ruleCode:"UNKNOWN"},{url:"test"},{expression:"true"}])
    expect(()=>parse({passive:{...passive,...bad}})).toThrow();
  expect(()=>parse({product:undefined,passive})).toThrow();
  expect(declaredService("Demo")).toEqual({product:"Demo",version:null});
  expect(stage({code:"SQLI_ATTACK_DETECTED",status:"open"})).toBe("watch");
  expect(stage({code:"STACK_TRACE_LEAK",status:"confirmed"})).toBe("confirmed");
});

it("requires both batch and distinct thresholds and avoids duplicating the large-volume detection",()=>{
  const c={mature:false,requests:5,ip:0,actor:5,dormant:false,anonymous:0,distinct:30,pages:5,pagedValues:30};
  expect(analyze(c,null)).toMatchObject([{code:"BEHAVIOR_PAGED",observed:30}]);
  expect(analyze({...c,pages:4},null)).toHaveLength(0);
  expect(analyze({...c,pagedValues:29},null)).toHaveLength(0);
  expect(analyze({...c,distinct:101},null)).toMatchObject([{code:"BEHAVIOR_DISTINCT"}]);
});
