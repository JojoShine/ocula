import {createHmac,randomBytes} from "node:crypto";
import {promises as fs,createReadStream} from "node:fs";
import path from "node:path";
import os from "node:os";
import {z} from "zod";
import builtin from "./engine-catalog.json";
import {appPath} from "./app-path";
import {constantTimeEqual} from "./auth";
import {bundle,bundles,type Bundle,type CatalogView,type EngineRequest,type Engine} from "./engines";

export const adapterDir=path.resolve(process.cwd(),"../deploy/engines");
export const store=process.env.OCULA_ENGINE_STORE||"/run/ocula/engine-packages";
const cache=process.env.OCULA_ENGINE_CACHE||path.join(os.tmpdir(),"ocula-engine-"+process.getuid?.());
const entry=z.object({size:z.number().int().positive().max(1500*1024**2),sha256:z.string().regex(/^[a-f0-9]{64}$/),
  arch:z.enum(["x86_64","aarch64"]),image:z.string().regex(/^sha256:[a-f0-9]{64}$/).nullable(),
  versions:z.record(z.string().max(60)),counts:z.record(z.number().int().nonnegative()),
  relayBase:z.boolean().optional(),multiPort:z.boolean().optional(),
  url:z.string().regex(/^https:\/\/[\w.-]+(:\d+)?\/[\w./-]+$/).optional()}).strict();
export type Package=z.infer<typeof entry>;
export type Catalog=Partial<Record<Bundle,Package>>;
export const catalogSchema=z.record(z.enum(bundles),entry);
export class InstallError extends Error {}
async function optional(file:string){
  try{return await fs.readFile(file,"utf8");}catch(e){if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;}
}
export async function catalog():Promise<Catalog>{
  const data=await optional(path.join(store,"catalog.json"));
  const result=catalogSchema.parse(data?JSON.parse(data):builtin);
  // Older manifests omitted the passive scanner count for this exact ZAP archive.
  if(result.zap?.sha256===builtin.zap.sha256)result.zap.counts.zap=builtin.zap.counts.zap;
  return result;
}
export const certificate=()=>optional(path.join(store,"web.crt"));
export async function packageFile(key:Bundle,meta:Package){
  for(const file of [path.join(store,key+".tgz"),path.join(adapterDir,"packages",key+".tgz"),uploaded(meta)]){
    try{
      const st=await fs.lstat(file);
      if(st.isFile()&&st.size===meta.size)return file;
    }catch(e){if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;}
  }
}
export const uploaded=(p:Package)=>path.join(cache,p.sha256);
export async function prepareCache(){
  await fs.mkdir(cache,{recursive:true,mode:0o700});
  const stat=await fs.lstat(cache);
  if(!stat.isDirectory()||stat.uid!==process.getuid?.()||(stat.mode&0o077)!==0)throw new InstallError("离线缓存目录权限不正确");
}
const serverSecret=process.env.OCULA_SESSION_SECRET||randomBytes(32).toString("hex");
export function ticket(scope:string,deadline=Date.now()+20*60000){
  return deadline+"."+createHmac("sha256",serverSecret).update("engine:"+scope+":"+deadline).digest("hex");
}
export function validTicket(scope:string,value=""){
  const end=Number(value.split(".")[0]);
  return Date.now()<end&&constantTimeEqual(value,ticket(scope,end));
}
export const identity=(s:EngineRequest)=>JSON.stringify([s.host,s.port,s.username,s.authType,s.fingerprint]);
export const origin=process.env.OCULA_ENGINE_URL?.replace(/\/$/,"");
export const packageUrl=(k:Bundle)=>origin&&/^https:\/\/[\w.-]+(:\d+)?$/.test(origin)
  ?origin+appPath("/api/v1/engines/packages/")+k:undefined;
export async function catalogView(data:Catalog){
  const view:CatalogView={};
  for(const k of bundles){
    const item=data[k];if(!item)continue;
    const {size,arch,sha256,versions}=item;
    const local=!!await packageFile(k,item);
    view[k]={size,arch,sha256,versions,counts:item.counts,local,multiPort:item.multiPort,online:!!item.url||!!packageUrl(k)&&local};
  }
  return view;
}
export async function* streamPackages(mode:EngineRequest["mode"],requested:Bundle[],data:Catalog){
  if(mode==="online")return;
  for(const k of requested){
    const meta=data[k]!;
    if(mode==="offline"){
      await prepareCache();
      yield* createReadStream(uploaded(meta));
    }else if(meta.url){
      const res=await fetch(meta.url,{redirect:"error",signal:AbortSignal.timeout(600000),cache:"no-store"});
      if(!res.ok||!res.body)throw new InstallError("控制台下载失败，请核对安装包地址");
      let bytes=0;
      const reader=res.body.getReader();
      try{
        for(;;){
          const chunk=await reader.read();
          if(chunk.done)break;
          bytes+=chunk.value.length;
          if(bytes>meta.size)throw new InstallError("包大小与目录不一致");
          yield chunk.value;
        }
        if(bytes!==meta.size)throw new InstallError("安装包传输不完整");
      }finally{await reader.cancel();}
    }else{
      const file=await packageFile(k,meta);
      if(!file)throw new InstallError("控制台没有 "+k+".tgz，请上传匹配的离线包");
      yield* createReadStream(file);
    }
  }
}
export function checkPackages(keys:Engine[],requested:Bundle[],data:Catalog){
  for(const k of requested){
    if(!data[k]||keys.some(key=>bundle(key)===k&&!data[k]?.versions[key]))
      throw new InstallError("未配置适用的可信安装包，请先挂载目录");
  }
}
