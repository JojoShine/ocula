import {createHash} from "node:crypto";
import {mkdtemp,rm,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {afterEach,expect,it,vi} from "vitest";
import {bundles,engines} from "../engines";

vi.mock("../api-auth",async importOriginal=>({
  ...await importOriginal<typeof import("../api-auth")>(),writeAuditLog:vi.fn()
}));
let dir:string;
afterEach(async()=>{
  vi.unstubAllEnvs();
  vi.resetModules();
  if(dir)await rm(dir,{recursive:true,force:true});
});

it("supplies pinned metadata for every engine without an operator catalog",async()=>{
  dir=await mkdtemp(join(tmpdir(),"ocula-test-"));
  vi.stubEnv("OCULA_ENGINE_STORE",dir);
  const {catalog,checkPackages}=await import("../engine-packages");
  const meta=await catalog();
  expect(Object.keys(meta).sort()).toEqual([...bundles].sort());
  expect(()=>checkPackages([...engines],[...bundles],meta)).not.toThrow();
  await writeFile(join(dir,"catalog.json"),"invalid");
  await expect(catalog()).rejects.toThrow();
});

it("scopes upload grants, checks full contents and never exposes incomplete chunks",async()=>{
  dir=await mkdtemp(join(tmpdir(),"ocula-test-"));
  vi.stubEnv("OCULA_ENGINE_STORE",dir);
  vi.stubEnv("OCULA_ENGINE_CACHE",join(dir,"cache"));
  vi.stubEnv("OCULA_ENGINE_URL","https://example.test");
  const pkg=await import("../engine-packages");
  const meta=(await pkg.catalog()).runtime!;
  const sha256=createHash("sha256").update("abcd").digest("hex");
  const catalog={runtime:{...meta,size:4,sha256}};
  await writeFile(join(dir,"catalog.json"),JSON.stringify(catalog));
  const {GET,POST,PUT}=await import("../../app/api/v1/engines/packages/[key]/route");
  const url="https://example.test/api/v1/engines/packages/runtime",ctx={params:Promise.resolve({key:"runtime"})};
  const grant=pkg.ticket("upload:runtime:"+sha256);
  const put=async(body:string,offset:number,token=grant)=>(await PUT(new Request(url,{method:"PUT",body,
    headers:{"content-type":"application/octet-stream","content-length":String(body.length),
      "x-ocula-offset":String(offset),authorization:"Bearer "+token}}),ctx)).status;
  expect((await POST(new Request(url),ctx)).status).toBe(401);
  expect(await put("ab",0,pkg.ticket("download:runtime"))).toBe(401);
  expect(await put("ab",0,pkg.ticket("upload:zap:"+sha256))).toBe(401);
  expect(await put("ab",0)).toBe(200);
  expect((await pkg.catalogView(catalog)).runtime?.local).toBe(false);
  expect(await put("xx",2)).toBe(400);
  expect((await pkg.catalogView(catalog)).runtime?.local).toBe(false);
  expect(await put("ab",0)).toBe(200);
  expect(await put("cd",2)).toBe(200);
  expect((await pkg.catalogView(catalog)).runtime?.online).toBe(true);
  const get=(t:string)=>GET(new Request(url,{headers:{authorization:"Bearer "+t}}),ctx);
  expect((await get(grant)).status).toBe(401);
  expect(await (await get(pkg.ticket("download:runtime"))).text()).toBe("abcd");
});

it("retries through SSH only for an unavailable download, never for a failed digest",async()=>{
  dir=await mkdtemp(join(tmpdir(),"ocula-test-"));
  vi.stubEnv("OCULA_ENGINE_STORE",dir);
  vi.stubEnv("OCULA_ENGINE_URL","https://example.test");
  const {Duplex}=await import("node:stream");
  const {EventEmitter}=await import("node:events");
  const {engines,engineRequest}=await import("../engines");
  const meta=(await (await import("../engine-packages")).catalog()).runtime!;
  const sha256=createHash("sha256").update("abcd").digest("hex");
  await writeFile(join(dir,"catalog.json"),JSON.stringify({runtime:{...meta,size:4,sha256}}));
  await writeFile(join(dir,"runtime.tgz"),"abcd");
  const sent:string[]=[];
  const plans:string[]=[];
  let failure="download";
  const report={arch:"x86_64",os:"Linux",cores:1,free:1e10,ram:1e9,docker:true,systemd:true,
    web:"ocula-web",db:"db",port:3200,ready:true,conflicts:[],ifaces:[],errors:[],
    rows:engines.map(key=>({key,installed:key==="sigma",running:key==="sigma",version:null,
      at:null,alerts:null,cpu:null,memory:null,rules:null,checked:null,logs:[]}))};
  vi.doMock("../agent-deploy",()=>({
    buildSshConnectConfig:()=>({}),
    connectSsh:async()=>Object.assign(new EventEmitter(),{
      end:()=>{},exec:(_:string,cb:(err:null,stream:import("node:stream").Duplex)=>void)=>{
        let body="";
        const channel=new Duplex({
          read(){},write(chunk,_,done){body+=chunk.toString();done();},
          final(done){
            const [raw,bytes]=body.split("\n");
            const {mode,files}=JSON.parse(raw);
            plans.push(files["passive.yaml"]);
            sent.push(mode+":"+bytes);
            this.push(JSON.stringify(mode==="online"?{failed:failure}:{report})+"\n");
            this.push(null);done();
          }
        });
        cb(null,Object.assign(channel,{stderr:{resume(){}}}));
      }
    })
  }));
  try{
    const {executeEngine}=await import("../engine-ssh");
    const args=engineRequest.parse({host:"127.0.0.1",port:22,username:"test",password:"fixture",authType:"password",
      fingerprint:"SHA256:"+"a".repeat(43),mode:"auto",action:"install",confirmed:true,keys:["sigma"],proof:"fixture",
      hub:{web:report.web,db:report.db,port:report.port}});
    await executeEngine(args,{},()=>{});
    expect(sent).toEqual(["online:","relay:abcd"]);
    for(const plan of plans)expect(plan).toContain("sendRequests: false");
    failure="digest";
    await expect(executeEngine(args,{},()=>{})).rejects.toThrow();
    expect(sent).toEqual(["online:","relay:abcd","online:"]);
  }finally{vi.doUnmock("../agent-deploy");}
});
