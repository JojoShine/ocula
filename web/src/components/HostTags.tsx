"use client";

import { useState, type FormEvent } from "react";
import { Tags } from "lucide-react";
import { apiFetch } from "@/lib/ui-types";
import { hostTags } from "@/lib/host-filters";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";

const chip="inline-flex min-w-0 max-w-full rounded-md bg-cyan-50 px-2 py-0.5 text-xs text-cyan-800 [overflow-wrap:anywhere] dark:bg-cyan-950 dark:text-cyan-200";
const button="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";

export function HostTagList({tags,compact=false}:{tags:string[];compact?:boolean}) {
  if (!tags.length) return null;
  const visible=compact?tags.slice(0,3):tags;
  return <span className="flex min-w-0 flex-wrap gap-1.5">
    {visible.map(t=><span className={chip} key={t}>{t}</span>)}
    {visible.length<tags.length && <span className={chip} title={tags.slice(3).join("、")}>+{tags.length-3}</span>}
  </span>;
}

export function HostTagSelect({options,value,onChange}:{options:string[];value:string;onChange:(value:string)=>void}) {
  const tags=value.startsWith(":")&&!options.includes(value.slice(1))?[value.slice(1),...options]:options;
  return <Select className="w-44 max-w-full" ariaLabel="业务标签" value={value} onChange={onChange}
    options={[{value:"",label:"全部标签"},{value:"-",label:"未打标签"},...tags.map(t=>({value:":"+t,label:t}))]}/>;
}

const parse=(s:string)=>[...new Set(s.split(/[,，]/).map(t=>t.trim()).filter(Boolean))];

export function HostTagEditor({id,tags,options,saved}:{id:string;tags:string[];options:string[];saved:()=>void}) {
  const [draft,setDraft]=useState<string|null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  if (draft===null) return <div className="flex min-w-0 flex-wrap items-center gap-2">
    <HostTagList tags={tags}/>
    <button type="button" className={button} onClick={()=>{setError("");setDraft(tags.join("，"));}}>
      <Tags size={15}/>{tags.length?"编辑标签":"添加标签"}
    </button>
  </div>;
  const chosen=parse(draft);
  const choices=options.filter(t=>!chosen.includes(t));
  async function submit(event:FormEvent) {
    event.preventDefault();
    const result=hostTags.safeParse(chosen);
    if (!result.success) {setError("最多 12 个标签，每个标签不超过 32 个字符，不支持控制字符。");return;}
    setBusy(true);setError("");
    try {
      await apiFetch("/api/v1/devices",{method:"POST",body:JSON.stringify({action:"tags",id,tags:result.data})});
      setDraft(null);
      saved();
    } catch(e) { setError(e instanceof Error?e.message:"标签保存失败，请重试。"); }
    finally { setBusy(false); }
  }
  return <form onSubmit={submit} className="w-full min-w-0 max-w-2xl space-y-2 text-sm">
    <fieldset disabled={busy} className="flex min-w-0 flex-wrap items-center gap-2">
      <Input autoFocus aria-label="主机标签" containerClassName="min-w-0 flex-1 basis-52" value={draft}
        placeholder="输入业务标签，多个用逗号分隔" onChange={e=>setDraft(e.target.value)}/>
      <button className="rounded-lg bg-cyan-700 px-3 py-2 text-white hover:bg-cyan-600 disabled:opacity-50">保存标签</button>
      <button type="button" className={button} onClick={()=>setDraft(null)}>取消</button>
    </fieldset>
    <p className="text-xs text-slate-500 dark:text-slate-400">多个标签用逗号分隔，清空后保存可移除全部标签。</p>
    {choices.length>0 && <div className="flex max-h-24 flex-wrap gap-2 overflow-y-auto">
      {choices.map(t=><button type="button" className={chip+" hover:underline"} key={t} disabled={busy}
        onClick={()=>setDraft([...chosen,t].join("，"))}>+ {t}</button>)}
    </div>}
    {error && <p className="text-rose-500" role="alert">{error}</p>}
  </form>;
}
