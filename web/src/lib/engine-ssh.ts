import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import path from "node:path";
import {once} from "node:events";
import {z} from "zod";
import {buildSshConnectConfig,connectSsh} from "./agent-deploy";
import {bundle,inspection,needsPackage,phases,type Engine,type EngineRequest,type EngineEvent} from "./engines";
import {adapterDir,catalog,certificate,checkPackages,InstallError,origin,catalogView,packageUrl,streamPackages,ticket} from "./engine-packages";
import {appPath} from "./app-path";

const sources=["worker.py","sample.py","policies.yml","visits.yaml","passive.yaml","evaluate.py","offline.py","crowd.py","crs.py",
  "ocula-passive.service","ocula-passive.timer","live/config.py","live/ocula-ids.service","live/ocula-ids-send.service"];
const source=(name:string)=>readFile(path.join(adapterDir,name),"utf8");
const event=z.union([z.object({step:z.string().max(32)}),z.object({failed:z.string()}),z.object({report:inspection})]);

class DownloadUnavailable extends InstallError {}
export async function executeEngine(s:EngineRequest,tokens:Partial<Record<Engine,string>>,send:(v:EngineEvent)=>void){
  if(s.mode!=="auto"||!needsPackage(s.action))return runEngine(s,tokens,send);
  const view=await catalogView(await catalog());
  if(s.keys.every(k=>view[bundle(k)]?.online)){
    const embedded=s.action==="install"&&!s.keys.includes("live");
    send({step:"transfer",message:embedded?"先检查本站镜像中的安装包，缺少时通过 HTTPS 下载":"目标机将通过 HTTPS 下载，并按版本清单校验"});
    try{return await runEngine({...s,mode:"online"},tokens,send,embedded);}
    catch(e){
      if(!(e instanceof DownloadUnavailable))throw e;
      send({step:"transfer",message:"目标机无法下载，改用控制台中转"});
    }
  }else send({step:"transfer",message:"通过 SSH 从控制台传输安装包"});
  return runEngine({...s,mode:"relay"},tokens,send);
}
async function runEngine(s:EngineRequest,tokens:Partial<Record<Engine,string>>,send:(v:EngineEvent)=>void,embedded=false){
  const data=await catalog();
  const packages=needsPackage(s.action)?[...new Set(s.keys.map(bundle))]:[];
  checkPackages(s.keys,packages,data);
  const files:Record<string,string>={};
  if(!["inspect","logs","adopt"].includes(s.action))for(const name of sources)files[name]=await source(name);
  const cert=await certificate();
  const sensor=s.sensor&&{...s.sensor,config:{...s.sensor.config,Base:appPath()}};
  if(s.action==="install"&&s.routes){
    const Server=origin?.match(/^https:\/\/([\w.-]+)$/)?.[1];
    if(!Server||!data.live?.multiPort||!data.live.relayBase)throw new InstallError("请检查控制台 HTTPS 来源和多端口安装包");
  }else if(s.action==="install"&&s.keys.includes("live")){
    if(!s.sensor||origin!=="https://"+s.sensor.config.Server)
      throw new InstallError("实时转发地址必须与控制台 HTTPS 来源一致");
    if(!data.live?.relayBase&&(!cert||appPath()||!z.string().ip({version:"v4"}).safeParse(s.sensor.config.Server).success))
      throw new InstallError("此实时包仅支持已配置证书的 IPv4 根地址，请升级转发程序");
  }
  const remote:Record<string,unknown>={...data};
  if(s.mode==="online")for(const k of packages){
    const pkg=data[k]!;
    if(!pkg.url){
      const url=packageUrl(k);
      if(!url)throw new InstallError("在线安装需设置可信的 HTTPS 包地址");
      remote[k]={...pkg,url,ticket:ticket("download:"+k)};
    }
  }
  const payload=JSON.stringify({action:s.action,keys:s.keys,mode:s.mode,embedded,files,tokens,catalog:remote,
    packages,cert:cert??"",revision:s.revision,routes:s.action==="configure"?s.routes:undefined,
    sensor:s.action==="install"&&s.routes?{config:{Server:new URL(origin!).hostname,Base:appPath(),Routes:s.routes}}:sensor,hub:{...s.hub,base:appPath()}});
  // Only the repository's fixed program enters the SSH command. Credentials, package bytes
  // and all form values travel separately through stdin.
  const program=await source("manage.py");
  const command="if [ \"$(id -u)\" -eq 0 ]; then set --; else set -- sudo -n; fi; "+
    "py=python3; if ! command -v python3 >/dev/null && [ \"$(stat -c %u:%a /opt/ocula-engine-runtime)\" = 0:700 ]; "+
    "then py=/opt/ocula-engine-runtime/bin/python3; fi; exec \"$@\" \"$py\" -I -B -c '"+
    program.replaceAll("'","'\\''")+"'";
  let unavailable=false,phase="connect",failed="",report:z.infer<typeof inspection>|undefined;
  send({step:phase});
  const conn=await connectSsh({...buildSshConnectConfig(s),keepaliveInterval:15000,
    hostVerifier:(raw:Buffer)=>"SHA256:"+createHash("sha256").update(raw).digest("base64").replace(/=+$/,"")===s.fingerprint})
    .catch(()=>{throw new InstallError("SSH 连接失败，请核对指纹、凭据、目标地址和端口");});
  const timer=setTimeout(()=>conn.destroy(),30*60*1000);
  try{
    phase="prepare";
    send({step:phase});
    const channel=await new Promise<import("ssh2").ClientChannel>((resolve,reject)=>{
      conn.exec(command,(e,stream)=>e?reject(e):resolve(stream));
    });
    channel.stderr.resume();
    const submit=async()=>{
      const write=async(b:Uint8Array)=>{
        if(!channel.write(b))await once(channel,"drain");
      };
      await write(Buffer.from(payload+"\n"));
      let bytes=0,percent=0;
      const total=packages.reduce((n,k)=>n+data[k]!.size,0);
      for await(const b of streamPackages(s.mode,packages,data)){
        await write(b);bytes+=b.length;
        if(total&&bytes*100/total>=percent+5){percent=Math.floor(bytes*100/total);send({step:"transfer",message:"已发送 "+percent+"%"});}
      }
      channel.end();
    };
    const receive=async()=>{
      let pending="";
      for await(const chunk of channel){
        pending+=chunk.toString("utf8");
        if(pending.length>128*1024)throw Error("output");
        const lines=pending.split("\n");
        pending=lines.pop()!;
        for(const line of lines){
          const row=event.parse(JSON.parse(line));
          if("step" in row&&Object.hasOwn(phases,row.step)){
            if(row.step==="rollback")failed=phase;
            phase=row.step;
            send({step:phase});
          }else if("report" in row)report=row.report;
          else if("failed" in row){
            if(row.failed==="busy")throw new InstallError("目标机正在变更引擎，请等待完成后重新检查环境");
            if(row.failed==="download")unavailable=true;
          }
        }
      }
      if(!report)throw Error("no report");
      return report;
    };
    const [,result]=await Promise.all([submit(),receive()]);
    return result;
  }catch(e){
    if(unavailable)throw new DownloadUnavailable("目标机无法连接可信安装源，请改用控制台中转");
    if(e instanceof InstallError)throw e;
    const hint=phase==="restored"?"，已回滚":phase==="rollback"?"，回滚未完成，请核查目标机":
      phase==="prepare"?"，请确认 Linux、Python 3 和 root 或免交互 sudo 权限":"，请重新检查目标机状态";
    throw new InstallError((phases[failed||phase]||"远程操作")+"失败"+hint);
  }finally{
    clearTimeout(timer);
    conn.end();
  }
}
