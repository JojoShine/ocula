"use client";

import { useState } from "react";
import { FileDown, ClipboardCheck, ShieldAlert } from "lucide-react";
import { Input, Textarea } from "./ui/Input";
import { Select } from "./ui/Select";
import { appPath } from "@/lib/app-path";
import { formatDateTime, VERIFICATION_METHOD, type FactEvidenceDTO } from "@/lib/ui-types";
import { VERIFIED_IMPACT, evidenceReview, KEY_LABEL } from "@/lib/risk-review";
import type { Verification, VerificationInput } from "@/lib/fact-verification";

const methods = Object.entries(VERIFICATION_METHOD).map(([value,label])=>({value,label}));
const steps = {confirm:"确认风险",passed:"复核通过",failed:"复核未通过",fixed:"标记已修复"};
const secondary = "rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center gap-1.5 rounded-lg bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-800 disabled:opacity-50";

interface Props {
  fact: {id:string;status:string;assignee?:string|null;evidences:FactEvidenceDTO[];verifications?:Verification[]};
  saving: boolean;
  onSave: (verification:VerificationInput, assignee:string)=>Promise<void>;
}

export function FactVerification({fact,saving,onSave}:Props) {
  const history = fact.verifications ?? [];
  const confirmation = history.find(item=>item.step==="confirm");
  const confirmed = fact.status==="confirmed";
  const [form,setForm]=useState<"confirm"|"review"|null>(null);
  const [summary,setSummary]=useState("");
  const [impact,setImpact]=useState<VerificationInput["impact"]>();
  const [method,setMethod]=useState<VerificationInput["method"]>("evidence");
  const [assignee,setAssignee]=useState(fact.assignee ?? "");
  const [evidenceId,setEvidenceId]=useState(fact.evidences[0]?.id ?? "");
  const [error,setError]=useState("");
  const [downloading,setDownloading]=useState(false);
  const open=(mode:typeof form)=>{
    setImpact(confirmation?.impact);setSummary("");setError("");setMethod(mode==="review" ? "manual" : "evidence");
    setForm(mode===form ? null : mode);
  };
  const download=async()=>{
    setDownloading(true);
    setError("");
    try {
      const response=await fetch(appPath("/api/v1/facts/"+encodeURIComponent(fact.id)+"/report"),{
        method:"POST",credentials:"same-origin",cache:"no-store",
      });
      if (!response.ok || !response.headers.get("content-type")?.startsWith("application/pdf")) {
        throw new Error(response.status===409?"状态已变化，请刷新并核对确认记录。":"报告生成失败，请检查登录状态后重试。");
      }
      const blob=await response.blob();
      const link=document.createElement("a");
      link.href=URL.createObjectURL(blob);
      link.download="ocula-risk-"+fact.id+".pdf";
      link.click();
      window.setTimeout(()=>URL.revokeObjectURL(link.href),1000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "下载失败");
    } finally {setDownloading(false);}
  };
  const save=(step:VerificationInput["step"])=>onSave({
    method,step,summary:summary.trim(),...(step==="confirm" && {evidenceId,impact}),
  },assignee.trim());
  const canExport=confirmed || (fact.status==="fixed" && !!confirmation);
  const selected = fact.evidences.find(ev=>ev.id===evidenceId);
  const partialKey = selected?.matchedDataTypes.includes("private_key") &&
    evidenceReview(selected.maskedRequestJson)?.keyEvidence !== "pem_parsed";
  return <div className="space-y-3 text-xs">
    <div className="flex flex-wrap items-center gap-2">
      {fact.status!=="fixed" && <button type="button" disabled={saving} onClick={()=>open("confirm")}
        className={confirmed ? secondary : primary}>
        {!confirmed && <ShieldAlert className="h-3.5 w-3.5" />}
        {confirmed ? "补充确认依据" : "确认风险"}
      </button>}
      {confirmed && <button type="button" disabled={saving} className={primary} onClick={()=>open("review")}>
        <ClipboardCheck className="h-3.5 w-3.5" />登记复核
      </button>}
      {canExport && <button type="button" className={primary+" ml-auto"} onClick={()=>void download()}
        disabled={saving || downloading || !!form} title="报告仅使用已保存的核验说明，不含报文和内部备注">
        <FileDown className="h-3.5 w-3.5"/>{downloading?"正在生成…":"下载风险报告 PDF"}
      </button>}
    </div>
    {error && <p role="alert" className="text-rose-600 dark:text-rose-400">{error}</p>}
    {form && <div className="space-y-3 rounded-lg border border-cyan-300/70 bg-cyan-50/40 p-3 dark:border-cyan-900 dark:bg-cyan-950/20">
      {form==="confirm" && <div className="space-y-1.5">
        <div>确认依据 · 选择一条已核对的证据</div>
        <Select size="sm" ariaLabel="确认依据" value={evidenceId} onChange={setEvidenceId}
          options={fact.evidences.map((ev,index)=>{
            const kind=evidenceReview(ev.maskedRequestJson)?.keyEvidence;
            return {value:ev.id,label:"#"+(index+1)+" · "+formatDateTime(ev.occurredAt)+(ev.httpStatus?" · HTTP "+ev.httpStatus:" · 未提供状态码")+
              (kind?" · "+KEY_LABEL[kind]:""),description:ev.matchedPaths.slice(0,3).join("、")};
          })} />
        <Select size="sm" ariaLabel="已核实影响" value={impact ?? ""} onChange={value=>{
          if (!value) setImpact(undefined);
          else if (value==="credential" || value==="unauthorized" || value==="bulk" || value==="cross_account") setImpact(value);
        }} options={[{value:"",label:"维持原级别"},...Object.entries(VERIFIED_IMPACT).map(([value,label])=>({
          value,label:label+" · 至少"+(value==="bulk" || value==="cross_account" ? "严重" : "高危"),
        }))]}/>
        <p className="leading-5 text-slate-600 dark:text-slate-300">仅在核实实际影响后提级，须填写核验说明。请求参数命中或 HTTP 200 均不足以证明攻击成功。</p>
        {partialKey && <p className="leading-5 text-amber-700 dark:text-amber-300">这条证据未确认完整私钥。请先核对构建产物，再记录核验结果和版本对应关系。</p>}
      </div>}
      <div className="grid gap-2 sm:grid-cols-2">
        <Select ariaLabel="核验方式" size="sm" value={method} onChange={value=>{
          if (value==="manual"||value==="artifact"||value==="owner"||value==="evidence") setMethod(value);
        }} options={methods}/>
        <Input size="sm" value={assignee} maxLength={120} onChange={e=>setAssignee(e.target.value)}
          aria-label="跟进人" placeholder="跟进人（仅内部）"/>
      </div>
      <Textarea value={summary} rows={3} maxLength={240} onChange={e=>setSummary(e.target.value)}
        aria-label="报告核验说明" placeholder={form==="confirm"?"说明核验对象、事实和影响范围。历史记录需注明人工核验依据。":"记录修复版本、核对过程与结果。没有新流量不能作为修复依据。"} />
      <p className="leading-5 text-slate-600 dark:text-slate-300">核验说明将写入对外 PDF，请勿填写凭证、报文或个人信息。保存后可下载报告。</p>
      <div className="flex flex-wrap gap-2">
        {form==="confirm" ?
          <button type="button" className={primary} disabled={saving || !selected || ((impact || partialKey || method!=="evidence") && !summary.trim())}
            onClick={()=>void save("confirm")}>保存确认依据</button> :
          <>
            <button type="button" className={primary} disabled={saving || !summary.trim()} onClick={()=>void save("passed")}>复核通过并标记已修复</button>
            <button type="button" className={secondary} disabled={saving || !summary.trim()} onClick={()=>void save("failed")}>未通过，继续整改</button>
          </>}
        <button type="button" className={secondary} onClick={()=>open(null)} disabled={saving}>取消</button>
      </div>
    </div>}
    {history.length>0 && <details className="leading-5 text-slate-600 dark:text-slate-300">
      <summary className="cursor-pointer">核验记录 · {steps[history[0].step]} · {formatDateTime(history[0].time)}{fact.assignee && " · "+fact.assignee}</summary>
      {history.map((entry,i)=><div key={i} className="mt-2 border-l-2 border-cyan-600 pl-3">
        <div>{steps[entry.step]} · {VERIFICATION_METHOD[entry.method]} · {formatDateTime(entry.time)}</div>
        {entry.impact && <p>已核实影响 · {VERIFIED_IMPACT[entry.impact]}</p>}
        {entry.proof && <p>所选证据 · {formatDateTime(entry.proof.time)} · {entry.proof.status?"HTTP "+entry.proof.status:"未提供状态码"}</p>}
        {entry.proof?.digest && <p className="break-all font-mono">SHA-256 {entry.proof.digest}</p>}
        {entry.summary && <p className="break-words">{entry.summary}</p>}
      </div>)}
    </details>}
  </div>;
}
