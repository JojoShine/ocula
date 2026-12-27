import { afterEach, expect, it, vi } from "vitest";
import { GET } from "../../app/api/v1/engines/intel/relay/route";
import { pullFeed } from "../intel-relay";

const data=vi.hoisted(()=>({
  indicators:vi.fn(async()=>[{kind:"sha256",value:"a".repeat(64),label:"sample"}]),
  source:vi.fn(()=>({enabled:true,version:"b".repeat(20),successAt:new Date(),count:1})),
}));
vi.mock("../prisma",()=>({default:{
  intelSource:{findUnique:({where}:{where:{id:string}})=>where.id==="relay"?{enabled:true,version:"publish",sealed:"shared"}:data.source()},
  intelIndicator:{findMany:data.indicators},
}}));
vi.mock("../ssh-monitor",()=>({unsealBoundCredential:(_:string,key:string)=>key}));
const config={version:"https://console.example/ocula",sealed:"shared"};
afterEach(()=>{vi.clearAllMocks();vi.unstubAllGlobals()});

it("authorizes feed-only pulls and skips downloading the same version",async()=>{
  const relay=async(url:string,init:RequestInit)=>GET(new Request(url,init));
  vi.stubGlobal("fetch",relay);
  expect((await GET(new Request("https://console.example/ocula/api/v1/engines/intel/relay?feed=bazaar"))).status).toBe(401);
  expect((await GET(new Request("https://console.example/ocula/api/v1/engines/intel/relay?feed=auth"))).ok).toBe(false);
  expect(data.indicators).not.toHaveBeenCalled();
  await expect(pullFeed("bazaar",{...config,sealed:"wrong"},null)).rejects.toThrow();
  const result=await pullFeed("bazaar",config,null);
  expect(result.items).toHaveLength(1);
  expect((await pullFeed("bazaar",config,result.version)).items).toBeUndefined();
  expect(data.indicators).toHaveBeenCalledTimes(1);
  data.source.mockReturnValueOnce({enabled:true,version:"a".repeat(20),successAt:new Date(0),count:1});
  await expect(pullFeed("bazaar",config,null)).rejects.toThrow();
});

it("rejects tampering and refuses cross-feed responses",async()=>{
  vi.stubGlobal("fetch",async(url:string,init:RequestInit)=>{
    const res=await GET(new Request(url,init));
    const bytes=new Uint8Array(await res.arrayBuffer());
    bytes[0]^=1;
    return new Response(bytes,{headers:res.headers});
  });
  await expect(pullFeed("bazaar",config,null)).rejects.toThrow("signature");
  vi.stubGlobal("fetch",(url:string,init:RequestInit)=>GET(new Request(url.replace("bazaar","urlhaus"),init)));
  await expect(pullFeed("bazaar",config,null)).rejects.toThrow();
});

it("retains exact URLhaus buckets and rejects a digest in the wrong bucket",async()=>{
  vi.stubGlobal("fetch",(url:string,init:RequestInit)=>GET(new Request(url,init)));
  const item={kind:"urlset",value:"aaa",label:"a".repeat(64)};
  data.indicators.mockResolvedValueOnce([item]).mockResolvedValueOnce([{...item,value:"bbb"}]);
  expect((await pullFeed("urlhaus",config,null)).items).toEqual([item]);
  await expect(pullFeed("urlhaus",config,null)).rejects.toThrow("invalid bucket");
});
