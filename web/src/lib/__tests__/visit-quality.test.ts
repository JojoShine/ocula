import {expect,it,vi} from "vitest";
import {IngestEventSchema} from "../protocol";
import {visitQuality} from "../visit-quality";
import {affectsEvidence,fieldConcern,matchesField} from "../field-review";

it("uses only explicitly trusted hops and never treats an IP hash as authenticated",()=>{
  const event=IngestEventSchema.parse({host:"example.test",occurredAt:new Date().toISOString(),method:"GET",
    rawPath:"/list",normalizedPath:"/list",statusCode:200,authType:"none",actorHash:"act_0123456789abcdefabcd",
    sourceIp:"203.0.113.2",quality:{peerIp:"192.0.2.1",forwarded:["203.0.113.2","192.0.2.2"],family:"browser"}});
  vi.stubEnv("OCULA_TRUSTED_PROXY_HOPS","n@192.0.2.1");
  try {
    expect(visitQuality(event,"other",false)).toMatchObject({ip:"192.0.2.1",sourceBasis:"peer",identitySeen:false});
    expect(visitQuality(event,"n",false)).toMatchObject({ip:"192.0.2.2",sourceBasis:"proxy",uaSeen:true,trafficClass:"user"});
    expect(visitQuality({...event,quality:{...event.quality!,invalid:true,family:"scheduled"}},"n",false))
      .toMatchObject({ip:"192.0.2.1",sourceBasis:"peer",trafficClass:"scheduled"});
    expect(visitQuality({...event,quality:undefined,normalizedPath:"/health"},"n",true))
      .toMatchObject({identitySeen:null,uaSeen:null,trafficClass:"health"});
  }finally{vi.unstubAllEnvs();}
});
it("does not pair independent arrays, or mix corrected directions",()=>{
  const field={direction:"response_body",jsonPath:"$.orderId",dataType:"bank_card"};
  const legacy={matchedDataTypes:["bank_card","cn_phone"],matchedPaths:["$.orderId","$.phone"],maskedRequestJson:{}};
  expect(fieldConcern(field,"api","/orders")).toContain("业务编号");
  expect(fieldConcern({...field,jsonPath:"$.paymentCard"},"api","/orders")).toBeNull();
  expect(matchesField(field,legacy)).toBe(false);
  expect(affectsEvidence(field,legacy)).toBe(true);
  expect(affectsEvidence(field,{...legacy,maskedRequestJson:{fieldRefs:[{...field,direction:"request_body"}]}})).toBe(false);
});

it("holds unparsed request tokens and generic envelope matches without suppressing concrete fields",()=>{
  const check=(dataType:string,jsonPath:string,direction="request_body")=>fieldConcern({direction,dataType,jsonPath},"api","/log");
  expect(check("jwt","$raw")).toContain("JWT");
  expect(check("jwt","$raw","response_body")).toBeNull();
  expect(check("jwt","$.accessToken")).toBeNull();
  expect(check("cn_phone","$.header")).toContain("封装");
  expect(check("bank_card","$.body")).toContain("封装");
  expect(check("china_id_card","$.body")).toContain("封装");
  expect(check("cn_phone","$.body.phone")).toBeNull();
  expect(check("bank_card","$.body.cardNumber")).toBeNull();
});

it("recognises health routes behind prefixes without treating ordinary calls as probes",()=>{
  const e=IngestEventSchema.parse({host:"example.test",occurredAt:new Date().toISOString(),method:"GET",
    rawPath:"/healthz",normalizedPath:"/healthz",statusCode:200,authType:"none",quality:{family:"absent",client:"absent"}});
  const check=(normalizedPath:string,method="GET")=>visitQuality({...e,normalizedPath,method},"n",false);
  for(const path of ["/custom-app/healthz","/a/api/v1/health","/api/health","/svc/actuator/health/","/api/readyz"])
    expect(check(path)).toMatchObject({trafficClass:"health",classConfidence:"medium"});
  for(const path of ["/app/healthz/data","/app/nothealthz","/app/login","/app/ping"])
    expect(check(path).trafficClass).not.toBe("health");
  expect(visitQuality({...e,normalizedPath:"/datamesh/healthz",statusCode:503},"n",false).trafficClass).toBe("health");
  expect(visitQuality({...e,normalizedPath:"/app/login",attackTrace:{userAgent:"Ocula-HealthCheck/1.0"}},"n",false).trafficClass).toBe("health");
  expect(check("/custom-app/healthz","POST").trafficClass).toBe("unknown");
  expect(visitQuality({...e,normalizedPath:"/app/healthz",quality:{family:"browser"}},"n",false).trafficClass).toBe("user");
  expect(visitQuality({...e,normalizedPath:"/app/healthz",quality:{family:"other",client:"scanner"}},"n",false).trafficClass).toBe("scanner");
});
