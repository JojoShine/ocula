import { expect,it } from "vitest";
import {mergeCatalog,parseCatalog} from "../knowledge";

const row={id:"ADVISORY-001",name:"维护公告",severity:"medium",cve:["CVE-2025-12345"]};
const pack={format:"afrog.metadata.catalog.v1",source:"demo",sourceVersion:"1",entries:[row,row]};
it("only accepts declarative metadata and rejects conflicting definitions",()=>{
  expect(parseCatalog(pack)).toMatchObject({duplicates:1,entries:[row]});
  for (const extra of [{expression:"x"},{rules:[]},{severity:"unknown"},{cve:["invalid"]},{name:""}]) {
    expect(()=>parseCatalog({...pack,entries:[{...row,...extra}]})).toThrow();
  }
  expect(()=>parseCatalog({...pack,entries:[row,{...row,name:"其他"}]})).toThrow();
  expect(()=>parseCatalog({...pack,remove:[row.id]})).toThrow();
  expect(()=>parseCatalog({...pack,entryCount:3})).toThrow();
});
it("merges by stable id, removes only explicit ids, and produces stable digests",()=>{
  const [one]=parseCatalog(pack).entries;
  const two={...one,id:"B"};
  const first=mergeCatalog([],[two,one],[]);
  expect(mergeCatalog([], [one,two],[]).digest).toBe(first.digest);
  expect(mergeCatalog(first.rows,[one],[])).toMatchObject({total:2,updated:0,removed:0});
  expect(mergeCatalog(first.rows,[{...one,name:"新版"}],["B"])).toMatchObject({updated:1,total:1,removed:1});
  expect(mergeCatalog(first.rows,[one],[],true)).toMatchObject({total:1,removed:1});
});
