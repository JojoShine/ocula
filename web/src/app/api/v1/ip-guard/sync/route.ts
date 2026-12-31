import {z} from "zod";
import {jsonError,requireAgentAuth} from "@/lib/api-auth";
import {extractBearerToken} from "@/lib/auth";
import {active,digest,eligible,guardBody,policyReceipts} from "@/lib/ip-guard";
import prisma from "@/lib/prisma";

const sync=z.object({host:z.string().min(1).max(253),firewall:z.boolean(),
  firewallIssue:z.enum(["checking","helper","binary","check","apply"]).optional(),
  nginxApplied:z.string().regex(/^[a-f0-9]{64}$/).optional(),
  applied:z.string().regex(/^[a-f0-9]{64}$/).nullable()}).strict();

export async function POST(req:Request){
  const token=extractBearerToken(req.headers.get("authorization"));
  if(!token)return jsonError("入口凭据无效",401);
  const input=sync.safeParse(await guardBody(req)).data;
  if(!input)return jsonError("同步参数无效");
  const {host,firewall,applied,firewallIssue,nginxApplied}=input;
  if((firewallIssue&&(firewall||applied))||(nginxApplied&&(firewall||applied)))
    return jsonError("入口回执状态冲突");
  const now=new Date();
  const legacy=/^ocula_guard_[a-f0-9]{64}$/.test(token);
  if(legacy&&(firewallIssue||nginxApplied))return jsonError("独立入口不支持分层回执");
  const auth=legacy?null:await requireAgentAuth(req);
  if(auth&&!auth.ok)return auth.response;
  if(auth&&auth.agent.mode!=="unified")return jsonError("仅限统一 Agent",403);
  const node=auth?{agentId:auth.agent.id,agent:{status:"active",mode:"unified",tokenHash:auth.agent.tokenHash}}:null;
  const where={host,asset:eligible,...(node?{bindings:{some:node}}:{tokenHash:digest(token),bindings:{none:{}}})};
  const site=await prisma.guardSite.findFirst({where,select:{entries:{where:active(now)}}});
  if(!site)return jsonError("入口未获本站授权",403);
  const {current:result,lookup}=policyReceipts(site.entries,now);
  const acknowledged=lookup(applied);
  const data={lastSync:now,firewall,
    applied:acknowledged&&(firewall||!acknowledged.some(b=>b.mode==="both"))?applied:null};
  const saved=node
    ?await prisma.guardBinding.updateMany({where:{host,...node,site:{asset:eligible}},data:{
      ...data,firewallIssue:firewallIssue??null,
      nginxApplied:lookup(nginxApplied)?nginxApplied:null,
    }})
    :await prisma.guardSite.updateMany({where,data});
  if(!saved.count)return jsonError("入口授权已撤销",403);
  // Both clients reject deadlines beyond a day. Receipts identify the original policy,
  // so refreshing a lease must neither change the revision nor extend the stored ban.
  const deadline=Math.floor(+now/1000)+86400;
  const blocks=result.blocks.map(b=>({...b,until:Math.min(b.until,deadline)}));
  return Response.json({host,revision:result.revision,blocks},{headers:{"Cache-Control":"no-store"}});
}
