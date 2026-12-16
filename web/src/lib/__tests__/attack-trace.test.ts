import {describe,expect,it} from "vitest";
import {IngestEventSchema} from "../protocol";
import {attackTrace} from "../attack-trace";
import {parseHarToIngestEvents} from "../detector";

const event=IngestEventSchema.parse({
  occurredAt:new Date().toISOString(),host:"shop.example",rawPath:"/orders",normalizedPath:"/orders",method:"GET",
  statusCode:403,authType:"none",sourceIp:"203.0.113.99",attackRequestId:"abc-12",
  attackTrace:{peerIp:"127.0.0.1",targetIp:"127.0.0.2",targetPort:3200,durationMs:20},
  maskedRequest:{queryKeys:["key"],maskedQuery:"key=private-test",bodyPreview:{kind:"json",shape:'{"password":"private-test"}'}},
  ephemeralRaw:{requestHeaders:{"X-Forwarded-For":"203.0.113.99, 192.0.2.1","User-Agent":"TestClient/1 token=private-test",
    Cookie:"secret=private-test",Authorization:"Bearer private-test"},responseBody:"private-test"},
});
describe("attack trace attribution",()=>{
  it("separates peer from unverified forwarding claims and never retains packet values",()=>{
    const result=attackTrace(event,"node",[]);
    expect(result).toMatchObject({sourceIp:"127.0.0.1",sourceBasis:"peer",trace:{targetPort:3200,durationMs:20,forwarded:["203.0.113.99","192.0.2.1"]}});
    expect(JSON.stringify(result)).not.toContain("private-test");
  });
  it("walks from the nearest trusted hop and scopes trust to a collector",()=>{
    expect(attackTrace(event,"node",["node@127.0.0.1"])).toMatchObject({sourceIp:"192.0.2.1",sourceBasis:"proxy"});
    expect(attackTrace(event,"other",["node@127.0.0.1"]).sourceIp).toBe("127.0.0.1");
    expect(attackTrace({...event,attackTrace:{...event.attackTrace,xff:"203.0.113.44,bad"}},"node",["node@127.0.0.1"]).sourceIp).toBe("127.0.0.1");
  });
  it("does not attribute a HAR server IP to a caller",()=>{
    const [har]=parseHarToIngestEvents({log:{entries:[{serverIPAddress:"192.0.2.1",request:{method:"GET",url:"https://shop.example/"},response:{status:200}}]}});
    expect(har.sourceIp).toBe("");
    expect(attackTrace(har,null,[])).toMatchObject({sourceIp:null,trace:{targetIp:"192.0.2.1"}});
  });
});
