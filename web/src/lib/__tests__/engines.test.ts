import {once} from "node:events";
import {generateKeyPairSync} from "node:crypto";
import {Server} from "ssh2";
import {describe,it,expect} from "vitest";
import {engineRequest,engines} from "../engines";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "../auth";
import {identity,ticket,validTicket} from "../engine-packages";
import {executeEngine} from "../engine-ssh";
import {readSSH} from "../ssh-monitor";
import {POST,GET} from "../../app/api/v1/engines/route";
import {PUT} from "../../app/api/v1/engines/packages/[key]/route";

const base={host:"127.0.0.1",port:22,username:"root",authType:"password",password:"fixture-only",
  fingerprint:"SHA256:"+"a".repeat(43),action:"inspect",keys:[]};
describe("engine lifecycle",()=>{
  it("keeps live ports scoped, explicit and separate from offline operations",()=>{
    const r={Iface:"lo",Address:"127.0.0.1",Host:"shop.example",Port:3218,Paths:["/api","/socket.io"]};
    const dedicated={...r,Port:31012,Paths:["/"],Dedicated:true};
    const edit={...base,action:"configure",keys:["live"],proof:"fixture",confirmed:true,revision:"a".repeat(64),routes:[r,dedicated]};
    expect(engineRequest.safeParse(edit).success).toBe(true);
    expect(engineRequest.safeParse({...edit,action:"install",revision:undefined}).success).toBe(true);
    for(const patch of [{keys:["suricata"]},{revision:undefined},{action:"stop"},{routes:[]},{routes:[r,r]},
      {routes:[r,{...r,Host:"SHOP.example"}]},{routes:[dedicated,{...dedicated,Host:"other.test"}]},
      {routes:[{...dedicated,Dedicated:false}]},{routes:[{...r,Dedicated:true}]},{routes:[{...r,Port:65536}]},
      ...["/../api","/app/./x","//","/a?b","/api/"].map(path=>({routes:[{...r,Paths:[path]}]}))])
      expect(engineRequest.safeParse({...edit,...patch}).success).toBe(false);
  });
  it("explains missing live scope before transfer without echoing SSH credentials",async()=>{
    const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
    const config={Server:"console.example.test",Address:"192.0.2.10",Port:80,Host:"shop.example.test"};
    for(const mode of ["auto","online","relay","offline"]){
      const input={...base,action:"install",keys:["live"],mode,confirmed:true,proof:"fixture",
        sensor:{iface:"eth0",config:{...config,Paths:[]}}};
      const response=await POST(new Request("https://example.test/api/v1/engines",{method:"POST",
        headers:{"content-type":"application/json",cookie},body:JSON.stringify(input)}));
      expect(response.status).toBe(400);
      const {error}=await response.json();
      expect(error).toContain("路径前缀");
      expect(error).not.toContain("SSH");
      expect(error).not.toContain(base.password);
      const withPaths=(Paths:string[])=>engineRequest.safeParse({...input,sensor:{iface:"eth0",config:{...config,Paths}}});
      for(const path of ["/","//","/shop//api","/shop?x=1"])expect(withPaths([path]).success).toBe(false);
      expect(withPaths(["/shop","/api/v1"]).success).toBe(true);
    }
  });
  it("rejects non-admin users before reading any package, inventory or SSH credentials",async()=>{
    const req=new Request("https://example.test/");
    expect((await GET(req)).status).toBe(401);
    expect((await POST(req)).status).toBe(401);
    expect((await PUT(req,{params:Promise.resolve({key:"live"})})).status).toBe(401);
  });
  it("binds inspection to the endpoint, account and host key, and prevents mixed scope",()=>{
    const s=engineRequest.parse(base);
    const proof=ticket(identity(s));
    expect(validTicket(identity(s),proof)).toBe(true);
    expect(validTicket(identity({...s,port:24}),proof)).toBe(false);
    expect(validTicket(identity(s),ticket(identity(s),Date.now()-1))).toBe(false);
    const action={...base,keys:["live"],proof,action:"start",confirmed:true};
    for(const change of [{keys:["live","sigma"]},{keys:["zap","zap"]},{keys:["other"]},{action:"install"},
      {host:"x;cmd"},{confirmed:false},{command:"unknown"},{password:""}])
      expect(engineRequest.safeParse({...action,...change}).success).toBe(false);
  });
  it("checks a real SSH handshake before authentication and keeps form values out of commands",async()=>{
    const hostKey=generateKeyPairSync("rsa",{modulusLength:2048}).privateKey.export({type:"pkcs1",format:"pem"});
    let authenticated=0,received="";
    const server=new Server({hostKeys:[hostKey]},client=>{
      client.on("error",()=>client.end());
      client.on("authentication",ctx=>{
        if(ctx.method==="password"&&ctx.password===base.password){authenticated++;ctx.accept();}
        else ctx.reject();
      });
      client.on("ready",()=>client.on("session",accept=>accept().on("exec",(acceptExec,_reject,info)=>{
        received=info.command;
        const channel=acceptExec();
        channel.on("data",()=>{ /* drain the request on this loopback-only fixture */ });
        channel.on("end",()=>{
          const report={arch:"x86_64",os:"Linux",cores:1,free:123,ram:123,docker:true,systemd:true,web:"ocula-web",db:"db",port:3200,
            ready:true,conflicts:[],ifaces:[],errors:[],rows:engines.map(key=>({key,installed:false,running:false,version:null,
              at:null,alerts:null,cpu:null,memory:null,rules:null,checked:null,logs:[]}))};
          channel.write(JSON.stringify({report})+"\n");
          channel.exit(0);channel.end();
        });
      })));
    });
    server.listen(0,"127.0.0.1");
    await once(server,"listening");
    try{
      const addr=server.address();
      if(!addr||typeof addr==="string")throw Error("no test socket");
      const target={...base,port:addr.port};
      const fingerprint=await readSSH(target);
      await expect(executeEngine(engineRequest.parse(target),{},()=>{})).rejects.toThrow("SSH");
      expect(authenticated).toBe(0);
      const report=await executeEngine(engineRequest.parse({...target,fingerprint}),{},()=>{});
      expect(authenticated).toBe(1);
      expect(report.rows).toHaveLength(6);
      expect(received).toContain("/opt/ocula-engine-runtime/bin/python3");
      expect(received).not.toContain(base.password);
      expect(received).not.toContain(fingerprint);
    }finally{server.close();}
  },15000);
});
