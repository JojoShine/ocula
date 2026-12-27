import {expect,it,vi} from "vitest";
import {versionGroups} from "../review-queue";

vi.mock("../cve-catalog-store",async()=>({
  loadActiveCatalog:vi.fn(async()=>{
    const catalog=(await import("../cve-catalog")).BUNDLED_CATALOG;
    return {catalog:{...catalog,cves:["7.86.0","8.1.0"].map((fixedVersion,i)=>({
      ...catalog.cves[0],component:"curl",distroBackportAware:false,cveId:"CVE-2026-99999"+i,
      ranges:[{maxExclusive:fixedVersion}],fixedVersion,
    }))}};
  }),
}));

it("keeps different CVE fixes in one installed version and separates unknown architectures",async()=>{
  const hosts=["amd64","x86_64",undefined].map((architecture,i)=>({
    id:String(i),name:"host-"+i,snapshot:{osId:"centos",osVersion:"7"},
    softwareAudit:{auditedAt:"2026-12-27T04:00:00Z",architecture,
      components:[{name:"curl",version:"7.29.0-51.el7_6.3",source:"package",builtAt:"2019-07-29"}]},
  }));
  const rows=await versionGroups({agentNode:{findMany:async()=>[]},sshDevice:{findMany:async()=>hosts}} as unknown as Parameters<typeof versionGroups>[0]);
  const curl=rows.filter(r=>r.title.startsWith("curl ")&&r.state==="watch");
  expect(curl).toHaveLength(2);
  expect(curl.map(r=>r.count)).toEqual([2,1]);
  const ids=new Set(curl[0].details.join(" ").match(/CVE-\d{4}-\d+/g));
  expect(ids.size).toBe(2);
  expect(curl[0].recommendation).toContain("CentOS Linux 7");
  expect(curl[0].recommendation).toBe(curl[1].recommendation);
  expect(curl[0].details.join(" ")).toContain("上游修复版本 7.86.0");
  expect(curl[0].details.join(" ")).toContain("上游修复版本 8.1.0");
  expect(curl[0].details.join(" ")).not.toContain(curl[0].recommendation!);
  expect(curl[0].cveCount).toBe(2);
  expect(curl[0].verdict).toContain(ids.size+" 个 CVE");
  expect(curl[0].details).toHaveLength(curl[1].details.length*2);
});

it("reuses one group identity without mixing host backports or dropping searchable evidence",async()=>{
  const {digestKey}=await import("../review-signals");
  const {reviewPage}=await import("../review-page");
  const hosts=[[],["CVE-2026-999990"]].map((patchedCves,i)=>({
    id:String(i),name:"host-"+i,snapshot:{osId:"centos",osVersion:"7"},
    softwareAudit:{auditedAt:"2026-12-27T04:00:00Z",architecture:"amd64",
      components:[{name:"curl",version:"7.29.0-51.el7_6.3",source:"package",builtAt:"2019-07-29",patchedCves}]},
  }));
  const rows=await versionGroups({agentNode:{findMany:async()=>[]},sshDevice:{findMany:async()=>hosts}} as unknown as Parameters<typeof versionGroups>[0]);
  const id="version:"+digestKey("centos 7 amd64","curl","7.29.0-51.el7_6.3（系统包·构建于 2019-07-29）","",true,"");
  const page=reviewPage(rows,new URLSearchParams("stage=watch&q=CVE-2026-999990"));
  expect(page.rows).toHaveLength(1);
  expect(page.rows[0]).toMatchObject({id,cveCount:2,count:2,sources:["host-0","host-1"]});
  const details=page.rows[0].details;
  expect(details).toHaveLength(3);
  expect(details.filter(d=>d.includes("host-1"))).toEqual([expect.stringContaining("CVE-2026-999991")]);
});

it("recomputes only changed hosts and never carries review state across reads",async()=>{
  const catalogs=await import("../cve-catalog-store");
  const advisories=await import("../host-advisories");
  const active=await catalogs.loadActiveCatalog();
  vi.mocked(catalogs.loadActiveCatalog).mockResolvedValue(active);
  const evaluate=vi.spyOn(advisories,"evaluateHostAdvisories");
  const hosts=["a","b"].map(id=>({
    id,name:id,snapshot:{osId:"centos",osVersion:"7",cpu:0},
    softwareAudit:{auditedAt:"2026-12-27T04:00:00Z",architecture:"amd64",
      components:[{name:"curl",version:"7.29.0-51.el7_6.3",source:"package",patchedCves:[] as string[]}]},
  }));
  const tx={agentNode:{findMany:async()=>[]},sshDevice:{findMany:async()=>hosts}} as unknown as Parameters<typeof versionGroups>[0];
  try{
    const first=(await versionGroups(tx)).find(r=>r.title.startsWith("curl "))!;
    first.details.length=0;
    first.history.push("private");
    first.state="done";
    hosts[0].snapshot.cpu=42;
    const fresh=(await versionGroups(tx)).find(r=>r.id===first.id)!;
    expect(fresh).toMatchObject({history:[],state:"watch",count:2});
    expect(fresh.details).toHaveLength(4);
    expect(evaluate).toHaveBeenCalledTimes(2);
    hosts[0].softwareAudit.components[0].patchedCves.push("CVE-2026-999990");
    const changed=(await versionGroups(tx)).find(r=>r.id===first.id)!;
    expect(changed.details).toHaveLength(3);
    expect(evaluate).toHaveBeenCalledTimes(3);
    vi.mocked(catalogs.loadActiveCatalog).mockResolvedValue({...active,catalog:{...active.catalog,cves:[]}});
    expect((await versionGroups(tx)).some(r=>r.id===first.id)).toBe(false);
    expect(evaluate).toHaveBeenCalledTimes(5);
  }finally{
    evaluate.mockRestore();
    vi.mocked(catalogs.loadActiveCatalog).mockReset();
  }
});

it("updates age-based recommendations without waiting for an inventory change",async()=>{
  const catalogs=await import("../cve-catalog-store");
  vi.mocked(catalogs.loadActiveCatalog).mockResolvedValue(await catalogs.loadActiveCatalog());
  const builtAt="2025-01-01T00:00:00Z";
  const hosts=[{id:"a",name:"a",snapshot:{osId:"kylin",osVersion:"V10",kernel:"5.10"},
    softwareAudit:{auditedAt:"2026-05-01T00:00:00Z",architecture:"amd64",kernelBuiltAt:builtAt,components:[]}}];
  const tx={agentNode:{findMany:async()=>[]},sshDevice:{findMany:async()=>hosts}} as unknown as Parameters<typeof versionGroups>[0];
  const boundary=Date.parse(builtAt)+18*30*86400000;
  vi.useFakeTimers();
  try{
    vi.setSystemTime(boundary-1);
    expect((await versionGroups(tx)).some(r=>r.title.startsWith("银河麒麟 V10 内核 "))).toBe(false);
    vi.setSystemTime(boundary);
    expect((await versionGroups(tx)).some(r=>r.title.startsWith("银河麒麟 V10 内核 "))).toBe(true);
  }finally{
    vi.useRealTimers();
    vi.mocked(catalogs.loadActiveCatalog).mockReset();
  }
});
