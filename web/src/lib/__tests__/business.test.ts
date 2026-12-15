import { describe, expect, it } from "vitest";
import { assignEndpoint, businessRule, type BusinessRule } from "../business";

const endpoint = {host:"demo.example",observedPort:0,normalizedPath:"/app/orders/{id}",businessId:null};
const group = (id:string,...rules:BusinessRule[])=>({id,rules});
const app = group("app",{host:"demo.example",path:"/app"});
const domain = group("site",{host:"demo.example"});

describe("business ownership",()=>{
  it("normalizes case, trailing separators and subtree notation without partial segment matches",()=>{
    expect(businessRule.parse({host:"Demo.EXAMPLE.",path:"/app/**"})).toEqual(app.rules[0]);
    expect(assignEndpoint({...endpoint,normalizedPath:"/app"},[app]).id).toBe("app");
    expect(assignEndpoint({...endpoint,normalizedPath:"/apple"},[app]).id).toBeNull();
    expect(assignEndpoint({...endpoint,host:"other.example"},[app]).id).toBeNull();
  });
  it("matches literal IPs, AND within each rule, OR across rules, no inferred port",()=>{
    const a=group("a",{host:"192.0.2.1",port:8080},{host:"demo.example",port:443,path:"/app"});
    expect(assignEndpoint(endpoint,[a]).id).toBeNull();
    expect(assignEndpoint({...endpoint,observedPort:443},[a]).id).toBe("a");
    expect(assignEndpoint({...endpoint,host:"192.0.2.1",observedPort:8080},[a]).id).toBe("a");
    expect(assignEndpoint({...endpoint,host:"192.0.2.1",observedPort:443},[a]).id).toBeNull();
  });
  it("prefers manual, then more constraints and longer paths, leaving ties unclaimed",()=>{
    const exact = group("orders",{host:"demo.example",path:"/app/orders"});
    expect(assignEndpoint(endpoint,[app,domain,exact]).id).toBe("orders");
    expect(assignEndpoint({...endpoint,businessId:"site"},[app,domain,exact])).toMatchObject({id:"site",reason:"手动指定"});
    expect(assignEndpoint(endpoint,[app,group("other",...app.rules),domain])).toMatchObject({id:null,reason:"规则冲突"});
    expect(assignEndpoint(endpoint,[group("same",...app.rules,...app.rules)])).toMatchObject({id:"same"});
    expect(assignEndpoint(endpoint,[]).id).toBeNull();
  });
  it("rejects broad empty and malformed rules",()=>{
    for(const r of [{},{host:"https://demo.example"},{host:"demo.example:443"},{path:"*"},{path:"/"},{port:0},{port:65536},{path:"/app?key=test"}]){
      expect(businessRule.safeParse(r).success).toBe(false);
    }
  });
});
