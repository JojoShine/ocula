import {expect,it} from "vitest";
import {consistentKeys,followsHop} from "../request-path";
import {IngestEventSchema,requestPathSchema} from "../protocol";
import {visitHop} from "../visit-hop";

const gateway="10.1.1.141",backend="10.1.1.11",target={ip:backend,port:80};
it("requires a compatible host boundary as well as consistent identifiers",()=>{
  const a={requestKey:"a",traceKey:"b"};
  expect(consistentKeys(a,{...a,traceKey:"c"})).toBe(false);
  expect(consistentKeys(a,{requestKey:null,traceKey:"b"})).toBe(true);
  expect(consistentKeys(a,{requestKey:null,traceKey:null})).toBe(false);
  const input={target:{ip:gateway,port:443}},out={peer:gateway,target};
  expect(followsHop(gateway,gateway,input,out)).toBe(true);
  expect(followsHop(gateway,backend,input,out)).toBe(false);
  expect(followsHop(gateway,backend,{attempts:[target]},out)).toBe(true);
  expect(followsHop(gateway,backend,{target},{...out,target:{...target,port:81}})).toBe(false);
  expect(followsHop(gateway,backend,{target},{...out,peer:"10.1.1.2"})).toBe(false);
});
it("bounds metadata, separates log and packet evidence and accepts legacy visits",()=>{
  expect(requestPathSchema.safeParse({attempts:Array(9).fill(target)}).success).toBe(false);
  expect(requestPathSchema.safeParse({requestKey:"raw id"}).success).toBe(false);
  const e=IngestEventSchema.parse({host:"example.test",occurredAt:new Date().toISOString(),method:"GET",
    rawPath:"/api",normalizedPath:"/api",statusCode:200,responseBytes:42,authType:"none"});
  expect(visitHop(e,"network")).toBeUndefined();
  const event={...e,requestPath:{target,attempts:[target]}};
  expect(visitHop(event,"network")?.create.data).toEqual({target});
  expect(visitHop(event,"log:a")?.create.data).toEqual({attempts:[target]});
  const old=visitHop({...e,attackTrace:{targetIp:backend,targetPort:80,requestId:"1234567890abcdef"}},"network");
  expect(old?.create.requestKey).toHaveLength(64);
  expect(old?.create.data).toMatchObject({target});
});
