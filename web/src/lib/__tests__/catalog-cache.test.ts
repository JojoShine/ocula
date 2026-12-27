import {expect,it,vi} from "vitest";
import {loadActiveCatalog} from "../cve-catalog-store";
import {BUNDLED_CATALOG} from "../cve-catalog";

const {findUnique}=vi.hoisted(()=>({findUnique:vi.fn()}));
vi.mock("../prisma",()=>({default:{hostAdvisoryCatalog:{findUnique}}}));
vi.mock("../cve-sync",()=>({isCveSyncRunning:()=>false}));

it("checks the catalog revision before reusing a parsed payload",async()=>{
  const saved={updatedAt:new Date(1),payload:BUNDLED_CATALOG,autoSync:true};
  findUnique.mockResolvedValueOnce(saved).mockResolvedValueOnce({updatedAt:new Date(1)})
    .mockResolvedValueOnce({updatedAt:new Date(2)}).mockResolvedValueOnce({...saved,updatedAt:new Date(2),autoSync:false});
  const first=await loadActiveCatalog();
  expect(first.custom).toBe(true);
  expect((await loadActiveCatalog()).catalog).toBe(first.catalog);
  expect(findUnique.mock.calls[1][0].select).toEqual({updatedAt:true});
  expect((await loadActiveCatalog()).autoSync).toBe(false);
});
