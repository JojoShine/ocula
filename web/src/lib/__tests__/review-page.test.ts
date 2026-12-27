import {expect,it} from "vitest";
import {group} from "../review-signals";
import {reviewPage} from "../review-page";

const rows=Array.from({length:25},(_,i)=>{
  const row=group(String(i),i===0?"web":"patch","软件 "+i,"example.test",1,1);
  row.state=i===0?"pending":"watch";
  row.details=["CVE-2026-"+(1000+i)];
  return row;
});
const page=(query:string)=>reviewPage(rows,new URLSearchParams(query));

it("paginates after filtering without changing stage or category counts",()=>{
  const result=page("stage=watch&domain=patch&page=2");
  expect(result.rows.map(r=>r.id)).toEqual(rows.slice(11,21).map(r=>r.id));
  expect(result.pagination).toMatchObject({total:24,page:2,totalPages:3});
  expect(result.stageCounts.watch).toBe(24);
  expect(result.domainCounts.patch).toBe(24);
  expect(page("stage=watch&page=5").rows).toHaveLength(4);
  expect(page("stage=auto").selected).toBe("pending");
  expect(page("stage=auto&domain=patch").selected).toBe("watch");
});
it("searches evidence on all pages before selecting a stage",()=>{
  const result=page("q=cve-2026-1024&stage=auto&page=3");
  expect(result.rows.map(r=>r.id)).toEqual(["24"]);
  expect(result.pagination.page).toBe(1);
  expect(page("q=notfound").rows).toHaveLength(0);
});
