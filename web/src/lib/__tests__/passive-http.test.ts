import { expect, test } from "vitest";
import { IngestEventSchema } from "../protocol";
import { passiveRecord } from "../passive-http";
const input={occurredAt:"2026-01-01T01:01:01Z",host:"example.test:81",method:"POST",rawPath:"/app/items",
 normalizedPath:"/app/items",statusCode:200,authType:"none",maskedRequest:{},maskedResponseSnippet:""};
const rules=[{host:"example.test",path:"/app"}];
test("scoped HTTP never enters normal evidence or admits credentials",()=>{
 const pair={requestHeaders:{},responseHeaders:{},response:{data:[{success:true}]}};
 const event=IngestEventSchema.parse({...input,passiveHttp:pair});
 expect(event).not.toHaveProperty("passiveHttp");
 expect(passiveRecord(event,pair,rules)?.response).toEqual(pair.response);
 for(const change of [{requestHeaders:{authorization:"private"}},{responseHeaders:{"set-cookie":"private"}},
  {query:{token:"private"}},{response:{data:[{password:"private"}]}}]){
  expect(passiveRecord(event,{...pair,...change},rules)).toBeUndefined();
 }
 expect(passiveRecord({...event,rawPath:"/apple"},pair,rules)).toBeUndefined();
 expect(passiveRecord(event,pair,[])).toBeUndefined();
});
