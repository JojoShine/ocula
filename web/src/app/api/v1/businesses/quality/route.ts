import { jsonError, requireReadSession } from "@/lib/api-auth";
import { collectionQuality } from "@/lib/collection-quality";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  const id=params.get("id"),page=Number(params.get("page")??1);
  if(!id || id.length>128 || !Number.isInteger(page) || page<1 || page>1000000)return jsonError("业务或页码无效");
  const data=await collectionQuality(id,page);
  return data?Response.json(data):jsonError("业务不存在",404);
}
