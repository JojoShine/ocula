"use client";
import {CatalogStatus} from "./CatalogStatus";
import {useEngineStatus} from "./useEngineStatus";
import {useRef,useState} from "react";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import type {EngineInventory} from "@/lib/engines";
import {sealBoundCredential} from "@/lib/device-seal";
import {Input} from "./ui/Input";
import {ConfirmButton} from "./ui/ConfirmDialog";

import {sourceStatus,type IntelState as State} from "@/lib/intel-status";
const path="/api/v1/engines/intel";
const panel="space-y-3 rounded-xl border border-slate-200 bg-white p-4 text-sm dark:border-slate-800 dark:bg-slate-900";
const small="text-xs leading-5 text-slate-500 dark:text-slate-400";
const btn="rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const when=(s?:string)=>s?formatDateTime(s):"—";

export function IntelPanel({nodes}:{nodes:EngineInventory["nodes"]}){
  const {data,load,refreshError}=useEngineStatus<State>(path,15000);
  const [busy,wait]=useState(false),[message,report]=useState(""),[error,fail]=useState("");
  const [source,pick]=useState("bazaar");
  const key=useRef<HTMLInputElement>(null),file=useRef<HTMLInputElement>(null),digest=useRef<HTMLInputElement>(null);
  async function send(action:string,id?:string,extra?:object){
    wait(true);report("");fail("");
    try{
      if(action==="key"){
        const value=key.current!.value.trim();
        if(!value||!data?.publicKey)throw Error("请填写有效的 Auth-Key");
        extra={sealed:await sealBoundCredential(data.publicKey,"intel:abuse.ch",value)};
        key.current!.value="";
      }
      if(action==="import"){
        const pack=file.current?.files?.[0];
        if(!pack||pack.size>4000000)throw Error("请选择 4 MB 以内的 JSON 文件");
        extra={text:await pack.text(),sha256:digest.current?.value.trim().toLowerCase()};
      }
      await apiFetch(path,{method:"POST",body:JSON.stringify({action,id,...extra})});
      report(action==="key"?"密钥已加密保存，正在检查已启用的订阅。请核对各来源的同步结果。":
        action==="sync"&&id==="urlhaus"?"已提交后台同步，请查看 URLhaus 状态。":action==="rollback"?"已恢复上一版并暂停该来源的自动同步。":"操作完成");
    }catch(e){fail(e instanceof Error?e.message:"操作失败")}
    finally{wait(false);await load()}
  }
  if(!data)return <p role="status">{refreshError||"正在读取规则与情报…"}</p>;
  const warnings=data.sources.filter(s=>!s.inactive&&s.enabled&&(s.failures>=3||s.stale));
  return <div className="space-y-4">
    {refreshError&&<p role="alert" className="text-amber-600">{refreshError}，当前显示上次统计</p>}
    <section className={panel}><CatalogStatus cve={data.cve} admin={data.admin}/></section>
    <section className={panel}>
      <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">恶意软件与访问情报</h3>
        {!data.mirror&&<a className="text-xs text-cyan-600 dark:text-cyan-300" href="https://auth.abuse.ch/user/me#api-access" target="_blank" rel="noreferrer">abuse.ch 账号与密钥 ↗</a>}
      </div>
      <p className={small}>{data.mirror?"三个情报库每小时从镜像同步，失败后 15 分钟重试，期间沿用上次成功的版本。":"三项订阅共用一把 Auth-Key。"}本地比对访问来源 IP、请求参数中的链接、外联目标和文件指纹。仅检查已采集的内容，不访问链接。请到「风险研判」核实命中，地址关联不能证明攻击或感染。</p>
      <div className="flex flex-wrap items-center gap-2">
        <span>{data.mirror?"情报镜像 · "+data.mirror:data.configured?"密钥已配置":"尚未配置密钥"}</span>
        {data.admin&&data.publicKey&&<>
          <Input type="password" autoComplete="new-password" ref={key} aria-label="abuse.ch Auth-Key" placeholder={data.configured?"填写新密钥以替换":"abuse.ch Auth-Key"} className="max-w-sm" />
          <button className={btn} disabled={busy} onClick={()=>send("key")}>加密保存并同步</button>
        </>}
        {data.admin&&!data.publicKey&&!data.configured&&<span>请先配置设备密钥或 OCULA_ABUSECH_KEY</span>}
      </div>
      {data.admin&&<details className={small}><summary className="cursor-pointer">离线导入情报</summary>
        <p className="my-2 break-all">选择来源并核对可信文件的 SHA-256。导入将替换该来源的当前指标，可回滚上一版。格式示例 <code>{JSON.stringify({source:"threatfox",indicators:[{kind:"domain",value:"sample.example",label:"示例"}]})}</code></p>
        <div className="flex flex-wrap items-center gap-2">
          {data.sources.filter(s=>s.feed).map(s=><button key={s.id} aria-pressed={source===s.id} className={btn+" aria-pressed:text-cyan-500"} onClick={()=>pick(s.id)}>{s.name}</button>)}
          <input className="max-w-full" ref={file} aria-label="离线情报文件" type="file" accept=".json"/>
          <Input ref={digest} className="max-w-xs" aria-label="文件 SHA-256" placeholder="文件 SHA-256"/>
          <ConfirmButton title="替换当前情报？" target={source} description="仅导入可信文件。在线订阅仍按原计划执行。" confirmLabel="校验并导入" disabled={busy} onConfirm={()=>send("import",source)}>导入</ConfirmButton>
        </div>
      </details>}
      {warnings.length>0&&<p className="text-amber-500">连续失败或长期未更新 · {warnings.map(s=>s.name).join("、")}</p>}
      {error?<p role="alert" className="text-rose-500">{error}</p>:<p role="status" className={small}>{busy?"处理中…":message}</p>}
    </section>
    {[true,false].map(feed=><section key={String(feed)} className={panel}>
      <h3 className="font-semibold">{feed?"情报订阅":"第三方规则版本检查"}</h3>
      <p className={small}>{feed?"暂停同步后保留现有指标。只保存情报，不下载病毒样本。":"自动检查上游版本或提交。上游版本与本地引擎版本分别展示，需核对兼容性后在「检测引擎」应用可信包。检查不会启动服务。YARA 本机使用 Ocula 精选规则。"}</p>
      {data.sources.filter(s=>s.feed===feed).map(s=>{
        const missing=feed&&!data.configured;
        const installed=nodes.filter(n=>n.row.key===s.id||(s.id==="suricata"&&n.row.key==="live"));
        const status=sourceStatus(s,data.configured);
        return <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-3 dark:border-slate-800">
          <div className="min-w-0 flex-1 basis-56 break-words"><strong>{s.name}</strong> <span className={small}>每 {s.hours} 小时</span>
            <p className={small}>{feed?s.count.toLocaleString()+" 项指标":"上游 "+(s.version?.slice(0,20)??"—")}{!feed&&s.previous&&s.previous!==s.version?" · 检测到上游变更":""}</p>
            {!feed&&installed.map((n,i)=><p key={i} className={small}>{n.row.key==="live"?"实时":n.host} · {n.row.running?"运行中":"已停用"} · {n.row.version??"—"} · {n.row.rules??"—"} 条</p>)}</div>
          <div className="min-w-0 flex-1 basis-56"><span className={s.error||s.stale?"text-amber-500":s.enabled&&!s.inactive&&!missing?"text-cyan-600 dark:text-cyan-300":small}>{status}</span>
            <p className={small}>{feed&&data.mirror?"源站更新":"上次成功"} {when(s.success)}{feed&&data.mirror&&<> · 本机检查 {when(s.checked)}</>}{s.busy ? " · 更新期间继续使用上次成功的版本" : " · 下次 "+when(s.next)}</p>
            {s.error&&!s.busy&&<p className="text-xs text-amber-500">{s.error} · 连续 {s.failures} 次</p>}</div>
          {data.admin&&!s.inactive&&<div className="flex flex-wrap gap-2">
            <button className={btn} disabled={busy||missing||!s.enabled||s.busy} onClick={()=>send("sync",s.id)}>{feed?"立即同步":"立即检查"}</button>
            <button className={btn} disabled={busy||s.busy} onClick={()=>send("switch",s.id,{enabled:!s.enabled})}>{s.enabled?"暂停":"恢复"}</button>
            {feed&&s.previous&&<ConfirmButton disabled={busy||s.busy} title="恢复上一版情报？" description="会暂停自动同步，已产生的证据将保留。" target={s.name} confirmLabel="回滚" onConfirm={()=>send("rollback",s.id)}>回滚</ConfirmButton>}
          </div>}
        </div>
      })}
    </section>)}
    <section className={panel}><h3 className="font-semibold">主机文件检查</h3>
      <p className={small}>Linux Agent 运行程序检查。32 MiB 以内每轮最多新读 24 个文件、合计 96 MiB。Agent 0.5.34 起支持分批检查更大的程序，每批最多 3 个、合计 512 MiB。跳过项可能在排队、因负载暂缓或超出上限，不代表安全。</p>
      <p className={small}>0.5.35 起可监听指定目录第一层新增或改写的普通文件。每 5 秒最多检查 4 个、合计 32 MiB。落地计数从 Agent 启动监听起累计。</p>
      {data.scans.map(s=>s.landing&&<p key={s.name}>{s.name} · 落地检查 · {when(new Date(s.landing.at).toISOString())} · 监听 {s.landing.watched} 个目录 · 已查 {s.landing.scanned} · 跳过 {s.landing.skipped} · 错误 {s.landing.errors}</p>)}
      {!data.scans.length&&<p>暂无文件检查回执</p>}
      {data.scans.map((s,i)=><p key={i}>{s.name} · {when(s.at)} · {Date.now()-Date.parse(s.at)>300000?"回执过期 · ":""}YARA {s.yara?"已配置":"未配置"} · 缓存及新查 {s.files} · 新查 {s.scanned} · 跳过 {s.skipped} · 错误 {s.errors}</p>)}
    </section>
    {data.subscriptions.length>0&&<section className={panel}><h3 className="font-semibold">外部规则源</h3>
      {data.subscriptions.map((s,i)=><p key={i}>{s.name} · v{s.version} · {s.enabled?"每 24 小时":"已暂停"} · {when(s.checkedAt)} {s.failed?"失败":""}</p>)}
    </section>}
  </div>;
}
