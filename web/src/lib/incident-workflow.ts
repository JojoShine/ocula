import type { Incident } from "@prisma/client";
import { z } from "zod";
import { abnormal, thresholds, windowMs } from "./business-health";

export const roles = {owner:"业务负责人",security:"安全人员",ops:"运维人员",developer:"研发人员"};
export const stages:Record<string,string> = {review:"待复核",pending:"待响应",working:"处置中",watching:"恢复观察",closed:"已结案"};
export const actions:Record<string,string> = {
  unassign:"退回待分派",submitReview:"提交复核",suggestFalse:"建议误报",returnReview:"退回补充",
  autoWatch:"关联风险已处置 · 开始观察",autoClose:"关联风险已处置 · 自动结案",
  externalDismiss:"忽略告警组内最后一条记录",externalClose:"第三方告警已忽略 · 自动结案",
  attached:"新增信号",inactive:"信号已结束",create:"新事件",assign:"分派",claim:"接手处置",note:"协作记录",watch:"开始观察",resume:"继续处置",
  escalate:"超时升级",verified:"恢复验证通过",interrupted:"恢复验证中断",close:"复盘结案",manualClose:"手动结案",
};
export function samplingOnly(action:string,signals:{kind:string;fingerprint?:string}[]){
  return ["create","attached","inactive","escalate","verified","interrupted"].includes(action)
    && signals.length>0 && signals.every(s=>s.kind==="host" && s.fingerprint?.endsWith(":stale"));
}

const text=z.string().trim().min(1).max(1500);
const base={id:z.string().min(1).max(100),revision:z.number().int().min(0).max(2147483646)};
export const resolutions = {fixed:"已修复",false_positive:"误报",accepted:"接受风险"} as const;
export const resolvedStatuses = [...Object.keys(resolutions),"mitigated"];
const decision=z.object({
  signalId:base.id,status:z.enum(["open","reopened","confirmed"]),
  occurrenceCount:z.number().int().nonnegative(),resolution:z.enum(["fixed","false_positive","accepted"]),
});
export type Decision=z.infer<typeof decision>;
export const command=z.discriminatedUnion("action",[
  z.object({...base,action:z.literal("assign"),assignee:z.string().trim().min(1).max(128)}),
  z.object({...base,action:z.literal("claim")}),
  z.object({...base,action:z.literal("resume"),body:text}),
  z.object({...base,action:z.literal("submitReview"),body:text}).strict(),
  z.object({...base,action:z.literal("suggestFalse"),body:text}).strict(),
  z.object({...base,action:z.literal("returnReview"),body:text}).strict(),
  z.object({...base,action:z.literal("note"),body:text}),
  z.object({...base,action:z.literal("watch"),body:text}),
  z.object({...base,action:z.literal("manualClose"),body:text,
    decisions:z.array(decision).min(1).max(100).refine(rows=>new Set(rows.map(row=>row.signalId)).size===rows.length).optional()}).strict(),
  z.object({...base,action:z.literal("close"),cause:text,resolution:text,followUp:text,
    falsePositive:z.boolean(),ruleFeedback:text.optional()}),
]).refine(c=>c.action!=="close" || !c.falsePositive || !!c.ruleFeedback);

export function permissions(user:{username:string;role:string},item:Pick<Incident,"stage"|"assignee"|"endedAt"|"verifiedAt">) {
  if (item.stage==="closed") return [];
  const admin=user.role==="admin";
  const mine=user.username===item.assignee;
  if(!admin) {
    if(!mine || !Object.hasOwn(roles,user.role))return [];
    if(item.stage==="pending")return ["claim"];
    return item.stage==="working"?["note","submitReview","suggestFalse"]:["note"];
  }
  const allowed=["note","manualClose","assign"];
  if(item.stage==="review" && item.assignee)allowed.push("returnReview");
  if(item.stage==="pending" && (mine||!item.assignee))allowed.push("claim");
  if((item.stage==="working"||item.stage==="review")&&item.endedAt)allowed.push("watch");
  if (item.stage==="watching") {
    allowed.push("resume");
    const age=item.verifiedAt ? Date.now()-+item.verifiedAt : Infinity;
    if (item.endedAt && age>=0 && age<=90000) allowed.push("close");
  }
  return allowed;
}

export function trafficRecovered(windows:{known:number;failures:number}[]) {
  const [current,previous]=windows;
  return !!previous && [current,previous].every(w=>w.known>=thresholds.known && 100*w.failures<thresholds.rate*w.known) &&
    !abnormal(current,previous);
}

export function continuous(points:{at:Date;ok:boolean}[],now:number) {
  let last=now-2*windowMs;
  for (const point of points) {
    if (!point.ok || +point.at-last>120000) return false;
    last=+point.at;
  }
  return now-last<=120000;
}

export function webhookBody(kind:string,content:string) {
  return kind==="feishu"?{msg_type:"text",content:{text:content}}:{msgtype:"text",text:{content}};
}

export function roleLabel(role:string) {
  if(role==="viewer")return "只读用户";
  if(role==="reset")return "首次修改密码";
  return Object.entries(roles).find(([id])=>id===role)?.[1]??"安全管理员";
}

export function incidentLink(base:string|undefined,id:string){
  if (!base || !/^[a-zA-Z0-9_-]{1,100}$/.test(id)) return "";
  const parsed=z.string().url().safeParse(base);
  if (!parsed.success) return "";
  const url=new URL(base);
  if (url.protocol!=="https:" || url.username || url.password || url.search || url.hash) return "";
  url.hash="incident="+id;
  return url.href;
}
