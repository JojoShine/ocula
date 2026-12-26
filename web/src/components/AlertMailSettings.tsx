"use client";

import { useEffect,useRef,useState } from "react";
import { Mail,X } from "lucide-react";
import { apiFetch } from "@/lib/ui-types";
import { Checkbox,Textarea } from "./ui/Input";

const url="/api/v1/alerts/mail";
type Settings={enabled:boolean;hosts:boolean;risks:boolean;recipients:string[];smtpReady:boolean;failed:number};
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";

export function AlertMailSettings({className}:{className:string}) {
  const [open,setOpen]=useState(false);
  return <>
    <button type="button" className={className+" inline-flex items-center gap-1.5"} onClick={()=>setOpen(true)}><Mail size={15}/>邮件告警</button>
    {open && <MailDialog close={()=>setOpen(false)}/>}
  </>;
}

function MailDialog({close}:{close:()=>void}) {
  const ref=useRef<HTMLDialogElement>(null);
  const [settings,setSettings]=useState<Settings>();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [saved,setSaved]=useState("");
  useEffect(()=>{
    const dialog=ref.current!;
    dialog.showModal();
    const controller=new AbortController();
    apiFetch<Settings>(url,{signal:controller.signal}).then(setSettings).catch(()=>{
      if (!controller.signal.aborted) setError("无法读取邮件配置，请关闭后重试。");
    });
    return ()=>{controller.abort();dialog.close();};
  },[]);

  async function save(form:FormData) {
    const recipients=String(form.get("recipients")).split(/[\s,，;；]+/).filter(Boolean);
    const enabled=form.has("enabled"),hosts=form.has("hosts"),risks=form.has("risks");
    setBusy(true);setError("");setSaved("");
    try {
      await apiFetch(url,{method:"POST",body:JSON.stringify({enabled,hosts,risks,recipients})});
      setSaved(enabled?"已保存并启用，将从新告警开始发送。":"已保存，邮件告警已关闭。");
    } catch(e) { setError(e instanceof Error?e.message:"保存失败，请重试。"); }
    finally { setBusy(false); }
  }
  return <dialog ref={ref} aria-labelledby="mail-title" onCancel={e=>{e.preventDefault();if (!busy) close();}}
    onKeyDown={e=>{if (e.key==="Escape") e.stopPropagation();}}
    className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-md overflow-auto rounded-2xl border border-slate-200 bg-white p-5 text-left text-sm text-slate-900 shadow-2xl backdrop:bg-slate-950/65 backdrop:backdrop-blur-sm sm:p-6 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
    <div className="mb-4 flex items-center gap-2">
      <Mail size={18} className="text-cyan-600 dark:text-cyan-400"/>
      <h2 id="mail-title" className="flex-1 text-base font-semibold">邮件告警</h2>
      <button type="button" disabled={busy} onClick={close} className="rounded-lg p-2 hover:bg-slate-400/10" aria-label="关闭对话框"><X size={17}/></button>
    </div>
    {error && <p role="alert" className="mb-3 text-rose-500">{error}</p>}
    {!settings ? !error && <p>正在读取配置…</p> :
      <form onSubmit={e=>{e.preventDefault();void save(new FormData(e.currentTarget));}} onChange={()=>{setSaved("");setError("");}}>
        <fieldset className="min-w-0 space-y-4" disabled={busy}>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-100 p-3 dark:bg-slate-800">
            <label><Checkbox name="enabled" defaultChecked={settings.enabled}/> 启用邮件告警</label>
            <span className={settings.smtpReady?muted:"text-xs text-amber-600"}>{settings.smtpReady?"SMTP 已配置":"SMTP 未配置"}</span>
          </div>
          <label className="block">收件邮箱
            <Textarea name="recipients" className="mt-2" rows={2} defaultValue={settings.recipients.join("\n")} placeholder="最多 10 个邮箱，用逗号或换行分隔"/>
          </label>
          <div className="space-y-2">
            <label className="block"><Checkbox name="hosts" defaultChecked={settings.hosts}/> 主机资源超限与恢复、主机安全提醒</label>
            <p className={muted}>覆盖全部 SSH 和探针主机。采集中断和恢复仅在站内显示，不发送邮件。可在「告警明细 → 主机阈值」调整 CPU、内存和根分区阈值。</p>
            <p className={muted}>Nginx 上游异常持续满 10 分钟才发邮件，恢复只留站内记录。同一主机同类异常恢复后 1 小时内不重复提醒。</p>
            <label className="block"><Checkbox name="risks" defaultChecked={settings.risks}/> 新增及复发的待处置 API 风险</label>
          </div>
          <p className={muted}>每分钟合并发送，不补发历史告警。更改配置会取消待发邮件，不影响业务事件通知。</p>
          {settings.failed>0 && !saved && <p className="text-amber-600">本次配置下有 {settings.failed} 条投递失败，请检查发信通道和邮箱。</p>}
          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4 dark:border-slate-700">
            <span role="status" className="mr-auto text-xs text-emerald-600 dark:text-emerald-400">{saved}</span>
            <button type="button" className="shrink-0" onClick={close}>关闭</button>
            <button className="shrink-0 rounded-lg bg-cyan-700 px-4 py-2 text-white hover:bg-cyan-600">{busy?"保存中…":"保存"}</button>
          </div>
        </fieldset>
      </form>}
  </dialog>;
}
