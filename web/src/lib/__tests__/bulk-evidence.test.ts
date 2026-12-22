import { expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { BulkEvidence } from "../../components/BulkEvidence";
import { inferPhones, responsePhones, phoneStatsSchema, mobileNumber } from "../bulk-evidence";
import type { IngestFinding } from "../protocol";
import type { FactEvidenceDTO } from "../ui-types";

const phone:IngestFinding = {direction:"response_body",jsonPath:"$.items[*].phone",dataType:"cn_phone",
  matchedCount:288,level:"L3",maskedSample:"[masked]"};
const old = {total:519,other:231,bulk:269,digests:256,otherPath:"$.items[*].image",
  refs:[phone,{direction:"response_body",dataType:"aliyun_ak",jsonPath:"$.items[*].image"}]};

it("counts complete mobile values once across country prefixes and skips free text",()=>{
  const values=[13800138000,"+86-13800138000","86 13800138000","备注 13900000001","[filtered]","[已遮蔽]"];
  expect(new Set(values.map(mobileNumber).filter(Boolean))).toEqual(new Set(["13800138000"]));
});

it("infers only when both fields and a count beyond the digest cap support it",()=>{
  expect(inferPhones(old)).toEqual({hits:288,distinct:269,paths:[phone.jsonPath],inferred:{total:519,other:231}});
  for (const changed of [{total:499},{bulk:256},{digests:255},{otherPath:"$.elsewhere"},{refs:[phone]},
    {refs:[{...phone,direction:"query"},old.refs[1]]}]) expect(inferPhones({...old,...changed})).toBeUndefined();
});
it("does not assign a whole-response count to a subset or invent missing counts",()=>{
  const fields=[phone,{...phone,jsonPath:"$.second"}];
  for (const event of [{findings:fields,responseDistinctPhoneCount:99},{findings:[phone]},
    {findings:[phone],responseDistinctPhoneCount:289}]) {
    expect(responsePhones(event,[phone])).toEqual({hits:288,paths:[phone.jsonPath]});
  }
  expect(responsePhones({findings:fields,responseDistinctPhoneCount:300},fields))
    .toEqual({hits:576,distinct:300,paths:[phone.jsonPath,"$.second"]});
  expect(phoneStatsSchema.safeParse({hits:1,distinct:3,paths:["$.phone"]}).success).toBe(false);
});
it("renders window and response metrics separately, including expired evidence",()=>{
  const ev:FactEvidenceDTO = {id:"item",occurredAt:"2026-12-20T00:00:00Z",httpStatus:200,authType:"none",
    sourceIp:null,actorHash:null,matchedDataTypes:["cn_phone"],matchedPaths:[phone.jsonPath],matchedCount:256,
    summary:{},ephemeralAvailable:false,bulk:{windowed:true,phones:inferPhones(old)}};
  const render = (evidence:FactEvidenceDTO)=>renderToStaticMarkup(createElement(BulkEvidence,{evidence,onOpen:()=>{}}));
  const html = render(ev);
  for (const label of ["至少 256","288 次","269 个","历史推算","169 个",phone.jsonPath,"查看本次证据摘要"]) expect(html).toContain(label);
  const single = render({...ev,matchedCount:269,bulk:{windowed:false,phones:responsePhones({findings:[phone],responseDistinctPhoneCount:269},[phone])}});
  expect(single).toContain("≥ 20");
  expect(single).not.toMatch(/历史推算|5 分钟|169 个/);
  expect(render({...ev,bulk:{windowed:true}})).toContain("未单独记录");
  const legacy = render({...ev,matchedCount:20,matchedPaths:["$.userPhone","$.visitorPhone"],bulk:{windowed:false}});
  expect(legacy).toContain("$.userPhone、$.visitorPhone");
  expect(legacy).toContain("未单独记录去重手机号数量");
  expect(legacy).not.toMatch(/按同类高敏值去重|20 个/);
});
