import type { KnowledgeBinding } from "./knowledge";
import PDFDocument from "pdfkit";
import { join } from "node:path";
import type { ApiEndpoint, Asset, RiskFact, RiskRule } from "@prisma/client";
import { reportText, type Verification } from "./fact-verification";
import { VERIFIED_IMPACT, KEY_LABEL } from "./risk-review";
import { getDataTypeLabel, SEVERITY_LABEL, VERIFICATION_METHOD } from "./ui-types";

type ReportFact = Pick<RiskFact,"id"|"status"|"severity"|"firstSeenAt"|"lastSeenAt"|"occurrenceCount"> & {
  rule: Pick<RiskRule,"code"|"name"|"description"|"remediation">;
  endpoint: Pick<ApiEndpoint,"method"|"normalizedPath"|"observedPort">;
  asset: Pick<Asset,"host"|"environment">;
};
interface ReportData {
  knowledge?:KnowledgeBinding|null;
  fact: ReportFact;
  proof: NonNullable<Verification["proof"]>;
  confirmation?: Verification;
  latest?: Verification;
  routing?:{entries:string[];nodes:string[]};
  generated: Date;
}
const dt = new Intl.DateTimeFormat("sv-SE", { timeZone:"Asia/Shanghai",dateStyle:"short",timeStyle:"medium" });
const date = (v: Date | string) => dt.format(new Date(v));
const ink="#14283e", teal="#007969", muted="#506579", line="#dae4eb";

export async function renderRiskReport({knowledge,fact,proof,confirmation,latest,generated,routing}:ReportData) {
  const doc = new PDFDocument({size:"A4",margin:0,autoFirstPage:false,
    info:{Title:"Ocula 风险整改报告",Author:"Ocula",CreationDate:generated}});
  const chunks: Buffer[] = [];
  const result = new Promise<Buffer>((resolve,reject)=>{
    doc.on("data",(chunk:Buffer)=>chunks.push(chunk));
    doc.once("error",reject);
    doc.once("end",()=>resolve(Buffer.concat(chunks)));
  });
  const fontDir=join(process.cwd(),"node_modules","@fontsource","noto-sans-sc","files");
  for (const weight of [400,700]) {
    doc.registerFont(String(weight),join(fontDir,"noto-sans-sc-chinese-simplified-"+weight+"-normal.woff"));
  }
  let y=0, page=0;
  const left=40, width=515, bottom=778;
  function text(value:string,x:number,top:number,size:number,color=ink,bold=false) {
    doc.font(bold?"700":"400").fontSize(size).fillColor(color).text(value,x,top,{lineBreak:false});
  }
  function rule(top:number) {doc.moveTo(left,top).lineTo(left+width,top).lineWidth(0.65).stroke(line);}
  function newPage() {
    doc.addPage();
    doc.rect(0,0,595.28,5).fill(teal);
    text("OCULA",left,21,14,teal,true);
    text("安全运营    /    风险整改报告",107,25,9,muted);
    text("生成时间   "+date(generated),402,25,8.5,muted);
    rule(51);
    rule(793);
    text("限授权整改人员使用     /     时间均为北京时间",left,803,8.5,muted);
    text("OCULA     /     "+String(++page).padStart(2,"0"),486,803,8.5,muted,true);
    y=63;
  }
  function space(h:number) { if (y+h>bottom) newPage(); }
  function section(n:string,title:string) {
    space(66);y+=10;
    text(n,left,y,11,teal,true);
    text(title,left+25,y-2,12,ink,true);
    y+=22;rule(y);y+=6;
  }
  function row(label:string,value:string) {
    const opts={width:width-89,lineGap:1.5};
    doc.font("400").fontSize(10);
    const height=Math.ceil(doc.heightOfString(value,opts));
    space(height+6);
    text(label,left,y+1,9,muted);
    doc.font("400").fontSize(10).fillColor(ink).text(value,left+89,y,opts);
    y+=height+6;
  }
  const fixed=fact.status==="fixed";
  const key=proof.types.includes("private_key");
  const severity=SEVERITY_LABEL[fact.severity] ?? "待定";
  const {asset,endpoint,rule:policy}=fact;
  const clean=(s:string)=>reportText(s).slice(0,420);
  const path=endpoint.normalizedPath.split(/[?#]/,1)[0].slice(0,1024).split("/").map(part=>
    /%[0-9a-f]{2}|@|^[\da-f-]{24,}$/i.test(part) ? "{参数}" : reportText(part)).join("/");
  newPage();
  text("风险整改报告",left,y,22,ink,true);
  doc.roundedRect(430,y+5,125,25,5).fill(fixed?"#e1f6ef":"#ffefe8");
  text(severity+"    /    "+(fixed?"已修复":latest?.step==="failed"?"复核未通过":"已确认"),442,y+9,10,fixed?teal:"#ae3c15",true);
  y+=40;
  text("风险编号    "+fact.id.replace(/[^a-zA-Z0-9_-]/g,"").slice(0,48),left,y,9,muted);
  y+=24;
  row("风险事项",clean(policy.name));
  row("受影响资产",clean(asset.host.split(/[/?#]/,1)[0])+"    ·    "+clean(asset.environment)+"    ·    观测端口 "+(endpoint.observedPort||"未记录"));
  if (routing) {
    row("对外入口",routing.entries.map(v=>v.replace(":","://"+clean(asset.host)+":")).join("    /    "));
    row("证据节点",routing.nodes.map(clean).join("、") || "当前证据无法定位到具体后端");
  }
  row("定位路径",clean(endpoint.method)+"  "+path);
  row("观测时间",date(fact.firstSeenAt)+"  至  "+date(fact.lastSeenAt)+"    /    累计 "+fact.occurrenceCount+" 次");
  section("01","确认依据");
  row("规则编号",/^[A-Za-z0-9_.-]{1,128}$/.test(policy.code) ? policy.code : clean(policy.code));
  if(proof.external)row("第三方告警",proof.external.ref+" · 管理员关联，原始记录请回查来源系统");
  row(proof.external?.received?"接收时间":"证据时间",date(proof.time)+(proof.status?"    /    HTTP "+proof.status:"    /    未提供状态码")+"    /    命中 "+proof.count+" 项");
  row("证据编号",proof.id.replace(/[^a-zA-Z0-9_-]/g,"").slice(0,64));
  row("命中类型",proof.types.map(getDataTypeLabel).join("、")||"规则事件");
  if (proof.paths.length) row("命中位置",proof.paths.map(p=>p==="$raw"?"正文（无字段路径）":p).join("、"));
  if (proof.digest) row("文件 SHA-256",proof.digest);
  if (key || proof.keyEvidence) row("自动核验",proof.keyEvidence ? KEY_LABEL[proof.keyEvidence]+"。未测试业务权限或实际用途。" : "历史证据仅记录私钥特征，未保留结构核验结果。");
  row("人工确认",confirmation ? date(confirmation.time)+"    /    "+VERIFICATION_METHOD[confirmation.method] : "历史已确认记录，未绑定原始确认依据。此处列出最近一次留存证据。");
  if (confirmation?.impact) row("已核实影响",VERIFIED_IMPACT[confirmation.impact]);
  if (confirmation?.summary) row("核验结论",clean(confirmation.summary));
  section("02","影响与整改");
  row("潜在影响",key ? "持有该文件的人员可能获得私钥。实际影响取决于密钥用途、信任范围和生效状态。" : clean(policy.description)||"请结合访问范围、数据类型及权限评估影响。");
  row("整改建议",key ? "核对使用方并轮换受影响的密钥，停用旧密钥。移除客户端和构建产物中的私钥，清理旧版本及缓存，并核查使用记录。" : clean(policy.remediation)||"请由应用负责人核对规则命中原因并修正。");
  if (knowledge) {
    const {entry,source,version}=knowledge;
    row("关联知识",clean(entry.name)+" · "+clean(entry.id));
    row("参考来源",clean(source)+" · "+clean(version)+" · 人工关联，仅供整改参考");
    if(entry.cve.length) row("参考 CVE",entry.cve.join("、"));
    if(entry.affected) row("适用范围",clean(entry.affected));
    if(entry.remediation) row("参考建议",clean(entry.remediation));
  }
  section("03","复核与验收");
  row("验收标准",key ? "核对新版本文件及缓存不再含私钥，并由密钥管理方确认旧密钥已停用。保留版本号和复核记录。" : "在授权范围内核对修复后同一接口及触发条件，确认风险已消除、正常功能可用，并记录版本及复核依据。");
  if (latest && (latest.step==="passed" || latest.step==="failed")) {
    row("人工复核",date(latest.time)+"    /    "+VERIFICATION_METHOD[latest.method]+"    /    "+(latest.step==="passed"?"通过":"未通过"));
    row("复核记录",clean(latest.summary));
  } else row("复核状态",fixed?"已人工标记修复，未登记复核结果。":"待整改方反馈并复核。未再观测到请求不能证明风险已修复。");
  doc.end();
  return result;
}
