import {createReadStream,createWriteStream,promises as fs} from "node:fs";
import {Readable} from "node:stream";
import {pipeline} from "node:stream/promises";
import {createHash} from "node:crypto";
import {z} from "zod";
import {jsonError,requireAdminSession,writeAuditLog} from "@/lib/api-auth";
import {extractBearerToken} from "@/lib/auth";
import {bundles} from "@/lib/engines";
import {catalog,packageFile,prepareCache,uploaded,ticket,validTicket} from "@/lib/engine-packages";

type Context={params:Promise<{key:string}>};
export async function GET(req:Request,ctx:Context){
  const parsed=z.enum(bundles).safeParse((await ctx.params).key);
  if(!parsed.success)return jsonError("无效安装包");
  const key=parsed.data;
  if(!requireAdminSession(req).ok&&!validTicket("download:"+key,extractBearerToken(req.headers.get("authorization"))??""))
    return jsonError("下载授权无效",401);
  const meta=(await catalog())[key];
  const file=meta&&await packageFile(key,meta);
  if(!meta||!file)return jsonError("未提供本地安装包",404);
  return new Response(Readable.toWeb(createReadStream(file)) as ReadableStream<Uint8Array>,{
    headers:{"content-type":"application/octet-stream","content-length":String(meta.size),"cache-control":"no-store",
      "content-disposition":'attachment; filename="'+key+'.tgz"'}});
}

// A transfer grant only permits staging one exact, pinned package. No SSH or install privileges.
const scope=(key:string,sha:string)=>"upload:"+key+":"+sha;
export async function POST(req:Request,ctx:Context){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))
    return jsonError("请从控制台操作",403);
  const key=z.enum(bundles).safeParse((await ctx.params).key);
  if(!key.success)return jsonError("无效安装包");
  const meta=(await catalog())[key.data];
  if(!meta)return jsonError("版本不可用",404);
  await writeAuditLog({actor:auth.username,action:"engine.upload.authorize",targetType:"engine_package",
    targetId:key.data,detailJson:{sha256:meta.sha256}});
  return Response.json({ticket:ticket(scope(key.data,meta.sha256))},{headers:{"Cache-Control":"no-store"}});
}

const writing=new Set<string>();
export async function PUT(req:Request,ctx:Context){
  const auth=requireAdminSession(req);
  const grant=extractBearerToken(req.headers.get("authorization"));
  if(!auth.ok&&!grant)return auth.response;
  const key=z.enum(bundles).safeParse((await ctx.params).key);
  if(!key.success||!req.body||req.headers.get("content-type")!=="application/octet-stream"||
      req.headers.get("sec-fetch-site")==="cross-site")return jsonError("请上传安装包文件");
  const meta=(await catalog())[key.data];
  if(!meta)return jsonError("版本不可用",404);
  if(!auth.ok&&!validTicket(scope(key.data,meta.sha256),grant??""))return auth.response;
  const length=Number(req.headers.get("content-length"));
  const offset=Number(req.headers.get("x-ocula-offset")??0);
  const end=offset+length;
  if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(length)||length<=0||end>meta.size||
      (!req.headers.has("x-ocula-offset")&&length!==meta.size))return jsonError("文件大小与版本清单不一致");
  const dest=uploaded(meta),tmp=dest+".part";
  if(writing.has(dest))return jsonError("该包正在上传",409);
  writing.add(dest);
  try{
    await prepareCache();
    if(offset===0)await fs.rm(tmp,{force:true});
    else if((await fs.lstat(tmp)).size!==offset)return jsonError("分片偏移不一致，请重新上传",409);
    const reader=req.body.getReader();
    async function* chunks(){
      let size=0;
      for(;;){
        const chunk=await reader.read();
        if(chunk.done)break;
        size+=chunk.value.length;
        if(size>length)throw Error("oversize");
        yield chunk.value;
      }
      if(size!==length)throw Error("incomplete");
    }
    await pipeline(chunks(),createWriteStream(tmp,{mode:0o600,flags:offset?"a":"wx"}));
    if(end<meta.size)return Response.json({offset:end});
    const hash=createHash("sha256");
    for await(const part of createReadStream(tmp))hash.update(part);
    if(hash.digest("hex")!==meta.sha256){
      await fs.rm(tmp,{force:true});
      return jsonError("安装包 SHA-256 校验失败");
    }
    await fs.rename(tmp,dest);
    await writeAuditLog({actor:auth.ok?auth.username:"engine-transfer",action:"engine.upload",targetType:"engine_package",targetId:key.data,detailJson:{sha256:meta.sha256}});
    return Response.json({ok:true});
  }catch{return jsonError("上传失败，请检查文件、空间及代理限制",500);}
  finally{writing.delete(dest);}
}
