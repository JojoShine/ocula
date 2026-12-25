import { expect, it } from "vitest";
import { authClue, businessIdentifier, historicalNumberLabel, credentialContext, factReview, classifyHistorical, isMetadataField, distinctResponseCount } from "../risk-review";
import type { IngestFinding } from "../protocol";

const flag = { direction:"response_body", dataType:"password", level:"L4", matchedCount:55,
  jsonPath:"$.data.menuList[*].isPassword", maskedSample:"" } satisfies IngestFinding;
const phone = {...flag, dataType:"cn_phone", jsonPath:"$.rows[*].phone"};
const id = {...flag, dataType:"china_id_card", jsonPath:"$.rows[*].idNumber"};
it("recognizes flag and policy keys without matching real credential fields or query parameters", () => {
  for (const key of ["isPass","is_pass","is-pass","isPassword","password_enabled","passwordPolicy","pwdStatus","requirePassword","passwordMinLength"]) {
    expect(isMetadataField({...flag,jsonPath:"$.rows[*]."+key})).toBe(true);
  }
  for (const key of ["isPass.password","isPassHash","pass","password","dbPassword","user_password","isPasswordHash","passwordPolicy.secret"]) {
    expect(isMetadataField({...flag,jsonPath:"$."+key})).toBe(false);
  }
  expect(isMetadataField({...flag,direction:"query"})).toBe(false);
  expect(isMetadataField({...flag,dataType:"private_key"})).toBe(false);
});
it("does not multiply rows by columns or trust repeated masked values", () => {
  const hashes = Array.from({length:24},(_,i)=>i.toString(16).padStart(32,"0"));
  expect(distinctResponseCount([id],{},0)).toBe(0);
  expect(distinctResponseCount([id],{responseValueHashes:[hashes[0],hashes[0]]},0)).toBe(1);
  expect(distinctResponseCount([id,phone],{responseValueHashes:hashes,responseDistinctPhoneCount:12},0)).toBe(12);
  expect(distinctResponseCount([id],{responseValueHashes:hashes},0)).toBe(24);
  expect(distinctResponseCount([id],{responseValueHashes:hashes},10)).toBe(14);
});
it("does not demote a real historical password or overwrite mixed evidence", () => {
  const metadata={matchedPaths:[flag.jsonPath],matchedDataTypes:["password"],matchedCount:55};
  const actual={...metadata,matchedPaths:["$.user.password"]};
  expect(classifyHistorical("SECRET_KEY_RESPONSE_LEAK",[metadata])).toBeTruthy();
  expect(classifyHistorical("SECRET_KEY_RESPONSE_LEAK",[metadata,actual])).toBeNull();
  expect(classifyHistorical("BULK_SENSITIVE_EXPORT",[{...metadata,matchedPaths:[flag.jsonPath,phone.jsonPath],matchedDataTypes:["password","cn_phone"],matchedCount:56}])).toBeNull();
});
it("distinguishes signed resource identifiers from other credentials",()=>{
  const resource='{"photo":"https://bucket.oss.example.aliyuncs.com/file?OSSAccessKeyId=MASK&Signature=MASK"}';
  const check=(types:string[],paths:string[],snippet=resource)=>credentialContext("GET","/api/resource",200,types,paths,snippet,false);
  expect(check(["aliyun_ak"],["$.photo"])?.confidence).toBe("watch");
  expect(check(["aliyun_ak","secret_key"],["$.photo","$.secret"])).toBeNull();
  expect(check(["aliyun_ak"],["$.unrelated"])).toBeNull();
  expect(check(["aliyun_ak"],["$.photo"],resource.replace("Signature","other"))).toBeNull();
  const pair=["$.data.session.accessToken","$.data.session.refreshToken"];
  expect(credentialContext("POST","/bind/complete",200,["jwt"],pair,"",false)?.confidence).toBe("watch");
  expect(credentialContext("POST","/bind/export",200,["jwt"],pair,"",false)).toBeNull();
  expect(credentialContext("POST","/bind/complete",200,["jwt"],pair.slice(0,1),"",false)).toBeNull();
  expect(credentialContext("GET","/api/bind",200,["jwt"],["$.data.token"],"",true)).toBeNull();
  expect(credentialContext("POST","/api/bind",200,["jwt"],["$.data.token"],"",false)).toBeNull();
});
it("preserves human confirmation and never assumes anonymous traffic proves exposure",()=>{
  const rule={code:"UNAUTH_SENSITIVE_PLAINTEXT"};
  expect(factReview({rule,status:"confirmed"}).confidence).toBe("high");
  expect(factReview({rule,status:"open"}).confidence).toBe("suspected");
  expect(factReview({rule,status:"observing"}).confidence).toBe("watch");
});

it("recognizes only named auth hints and exact business identifiers",()=>{
  expect(authClue(["X-Access-Token"],[],[])).toBe("认证请求头");
  expect(authClue(["X-Forwarded-User"],[],[])).toBe("网关身份头");
  expect(authClue([],["$.session.access_token"],[])).toBe("请求体凭据字段");
  expect(authClue([],[],["x-signature"])).toBe("请求签名字段");
  expect(authClue(["user-agent","x-forwarded-for"],["$.isPassword"],["assign"])).toBeUndefined();
  expect(businessIdentifier("$.activeDeptIds[*]")).toBe(true);
  expect(businessIdentifier("$.activeDeptIds[*].card")).toBe(false);
  expect(historicalNumberLabel("bank_card",["$.activeDeptIds","$.cardNumber"])).toBeUndefined();
});

it("distinguishes a cleartext hop from the public login connection",()=>{
  const fact={status:"open",rule:{code:"CLEARTEXT_PASSWORD_TRANSPORT"}};
  const evidence={maskedRequestJson:{plaintextHttp:{scope:"non_loopback",destinationPort:6002}},
    matchedCount:1,matchedPaths:["$.password"],matchedDataTypes:["password"]};
  expect(factReview(fact,evidence).reason).toContain("公网入口");
  expect(factReview({...fact,status:"confirmed"},evidence).confidence).toBe("high");
});

it("distinguishes formats from verified credentials and dates header findings",()=>{
  const evidence={maskedRequestJson:{riskReview:{confidence:"high",reason:"old"}},matchedCount:1,
    matchedPaths:["$raw"],matchedDataTypes:["private_key"]};
  const key={status:"open",rule:{code:"SECRET_KEY_RESPONSE_LEAK"}};
  expect(factReview(key,evidence).confidence).toBe("suspected");
  expect(factReview({...key,status:"confirmed"},evidence).confidence).toBe("high");
  const jwt=factReview({status:"open",rule:{code:"QUERY_SENSITIVE_LEAK"}},{...evidence,matchedDataTypes:["jwt"]});
  expect(jwt.reason).toContain("JWT");
  const header={status:"open",rule:{code:"ACTIVE_SECURITY_HEADERS_MISSING"}};
  expect(factReview(header,{...evidence,occurredAt:new Date(0),matchedDataTypes:[],maskedRequestJson:{}}).reason).toContain("复检");
});

it("distinguishes keys from legacy markers and rejects incompatible evidence",async()=>{
  const {IngestFindingSchema}=await import("../protocol");
  const {keyReview}=await import("../risk-review");
  expect(IngestFindingSchema.safeParse({...flag,keyEvidence:"secret_weak"}).success).toBe(false);
  const field={...flag,dataType:"private_key",jsonPath:"$raw",keyEvidence:"pem_fragment"} as const;
  expect(keyReview([field],"/js/app.js")?.confidence).toBe("watch");
  expect(keyReview([field],"/api/key")?.confidence).toBe("suspected");
  expect(keyReview([field,flag],"/js/app.js")).toBeUndefined();
  const review=keyReview([{...field,keyEvidence:"pem_parsed"}],"/js/app.js");
  const risk={status:"open",rule:{code:"SECRET_KEY_RESPONSE_LEAK"},endpoint:{normalizedPath:"/js/app.js"}};
  const old={matchedPaths:["$raw"],matchedDataTypes:["private_key"],matchedCount:1,maskedRequestJson:{}};
  expect(factReview(risk,old).reason).toContain("旧版");
  expect(factReview(risk,{...old,maskedRequestJson:{riskReview:review}}).confidence).toBe("high");
});

it("limits signed download and session exceptions to the matching credential",()=>{
  const url="https://demo.s3.amazonaws.com/object?X-Amz-Credential=MASK&X-Amz-Signature=MASK";
  const check=(data:object)=>credentialContext("GET","/photo",200,["aws_ak"],["$.image"],JSON.stringify(data),false);
  expect(check({image:url})?.confidence).toBe("watch");
  expect(check({image:url.replace("amazonaws.com","amazonaws.com.example.org")})).toBeNull();
  expect(check({image:"other",data:{image:url}})).toBeNull();
  expect(credentialContext("POST","/oauth/token",200,["jwt"],["$.access_token"],"",false)?.confidence).toBe("watch");
  expect(credentialContext("POST","/oauth/token",403,["jwt"],["$.access_token"],"",false)).toBeNull();
  expect(credentialContext("POST","/ha_smart_city/wx/api/v1/auth/register-by-phone",200,["jwt"],["$.data.token","$.data.refreshToken"],"",false)?.confidence).toBe("watch");
  expect(credentialContext("POST","/api/v1/auth/refresh-token",200,["jwt"],["$.data.token","$.data.refreshToken"],"",false)?.confidence).toBe("watch");
  expect(credentialContext("POST","/api/v1/user/login-by-phone",200,["jwt"],["$.data.token","$.data.refreshToken"],"",false)?.confidence).toBe("watch");
  expect(credentialContext("GET","/ha_smart_city/wx/api/v1/auth/register-by-phone",200,["jwt"],["$.data.token","$.data.refreshToken"],"",false)).toBeNull();
  expect(credentialContext("POST","/ha_smart_city/wx/api/v1/auth/register-by-phone",200,["jwt","private_key"],["$.data.token","$.data.privateKey"],"",false)).toBeNull();
  expect(credentialContext("POST","/api/v1/auth/export",200,["jwt"],["$.data.token","$.data.refreshToken"],"",false)).toBeNull();
  expect(credentialContext("POST","/api/v1/auth/register-by-phone",200,["jwt"],["$.data.token","$.other.refreshToken"],"",false)).toBeNull();
});

it("reviews identifier-only history without removing independent exposures",()=>{
  const sample={matchedPaths:["$.data[*].sitePhoto"],matchedDataTypes:["aliyun_ak"],matchedCount:231};
  expect(classifyHistorical("SECRET_KEY_RESPONSE_LEAK",[sample])?.confidence).toBe("watch");
  for(const other of ["cn_phone","secret_key","private_key"]) {
    expect(classifyHistorical("SECRET_KEY_RESPONSE_LEAK",[sample,{...sample,matchedDataTypes:[other]}])).toBeNull();
  }
});
