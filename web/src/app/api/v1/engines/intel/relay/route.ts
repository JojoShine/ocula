import prisma from "@/lib/prisma";
import {feeds,type Feed} from "@/lib/intel-formats";
import {authorized,fresh,packFeed,relayKey} from "@/lib/intel-relay";

export async function GET(req:Request){
  const feed=new URL(req.url).searchParams.get("feed") as Feed;
  if(!feeds.includes(feed))return new Response(null,{status:404});
  const relay=await prisma.intelSource.findUnique({where:{id:"relay"}});
  if(!relay?.enabled||relay.version!=="publish")return new Response(null,{status:404});
  const key=relayKey(relay),stamp=req.headers.get("x-ocula-time")??"";
  if(!authorized(key,feed,stamp,req.headers.get("x-ocula-proof")))return new Response(null,{status:401});
  const source=await prisma.intelSource.findUnique({where:{id:feed}});
  if(!source?.enabled||source.error||!source.successAt||!fresh(source.successAt)||!source.count||
    !source.version||!/^[a-f0-9]{20}$/.test(source.version))return new Response(null,{status:503});
  const version="mirror-"+source.version;
  const items=version===req.headers.get("x-ocula-version")?undefined:
    await prisma.intelIndicator.findMany({where:{feed,version:source.version},select:{kind:true,value:true,label:true}});
  return packFeed(key,feed,stamp,{version,count:source.count,successAt:source.successAt,items});
}
