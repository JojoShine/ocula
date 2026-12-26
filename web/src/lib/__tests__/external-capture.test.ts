import {it,expect} from "vitest";
import {filteredPacket,readCaptures,utf8Collision} from "../external-capture";
import {displayPacket} from "../risk-packet";
import {parseAlerts} from "../external-alerts";

it("requires a unique benign Chinese argument explaining the 941310 bytes",()=>{
  const hit={provider:"crs",ruleKey:"941310",matchContext:"请求参数 · title"};
  const title="异地示例开放";
  const row={requestHeaders:{"content-type":"application/json"},responseHeaders:{"content-type":"application/json; charset=utf-8"},request:{title}};
  expect(utf8Collision(hit,row)).toBe(true);
  expect(utf8Collision({...hit,matchContext:hit.matchContext+" · 请求 1 条规则 · 参考分 5"},row)).toBe(true);
  expect(utf8Collision({...hit,matchContext:hit.matchContext+" · 请求 2 条规则 · 参考分 10"},row)).toBe(false);
  expect(utf8Collision(hit,{...row,request:{},query:{title}})).toBe(true);
  expect(utf8Collision(hit,{...row,request:{data:{title}}})).toBe(true);
  for(const value of ["正常标题","放异",title+"<tag>",title+"%3C",title+"&lt;",title+"script",title+"\u200d",title+"／",null])
    expect(utf8Collision(hit,{...row,request:{title:value}})).toBe(false);
  expect(utf8Collision(hit,{...row,query:{title}})).toBe(false);
  expect(utf8Collision(hit,{...row,request:{title,data:{title}}})).toBe(false);
  expect(utf8Collision(hit,{...row,responseHeaders:{"content-type":"text/html; charset=gbk"}})).toBe(false);
  for(const change of [{ruleKey:"941100"},{provider:"zap"},{matchContext:null},{matchContext:"参数名 · title"},{matchContext:"请求参数 · name"}])
    expect(utf8Collision({...hit,...change},row)).toBe(false);
});

it("keeps filtered JSON, form and query projections separate from feed data",async()=>{
  const hit={_oculaRef:"../invalid:0",transaction:{time_stamp:new Date().toISOString(),request:{method:"POST",
    headers:{Host:"example.test"},uri:"/orders"},response:{http_code:200},
    messages:[{details:{ruleId:"941310",variable:"ARGS:title",data:"private"}}]}};
  const refs=new Map<string,string>();
  const {rows}=parseAlerts("crs",JSON.stringify(hit),refs);
  expect(JSON.stringify(rows)).not.toMatch(/private|invalid/);
  expect((await readCaptures(rows,refs)).size).toBe(0);
  const record={requestHeaders:{"content-type":"application/x-www-form-urlencoded"},responseHeaders:{},
    request:{title:"示例标题"},query:{page:1},response:{code:200,success:true}};
  const packet=filteredPacket(record);
  expect(packet?.requestBody).toBe(new URLSearchParams({title:"示例标题"}).toString());
  expect(packet?.queryString).toBe("page=1");
  expect(packet?.responseBody).toContain("[filtered]");
  expect(displayPacket({...packet,maskedOnly:true}).requestBody).toBe("title=[已遮蔽]");
  expect(filteredPacket({...record,response:{password:"private"}})).toBeUndefined();
});
