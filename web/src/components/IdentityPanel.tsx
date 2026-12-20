"use client";

import {useEffect,useState} from "react";
import type {IdentityBinding} from "@prisma/client";
import type {IdentityReport} from "@/lib/identity";
import {apiFetch} from "@/lib/ui-types";
import {appPath} from "@/lib/app-path";
import {Input,Textarea} from "./ui/Input";
import {Select} from "./ui/Select";
import {ConfirmButton,ConfirmDialog} from "./ui/ConfirmDialog";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";

const control="rounded-lg border border-slate-200 px-3 py-2 disabled:opacity-50 dark:border-slate-700 aria-pressed:border-cyan-500 aria-pressed:text-cyan-600 dark:aria-pressed:text-cyan-400";
const box="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-800";
const muted="text-slate-500 dark:text-slate-400";
const tabs={all:"全部",known:"已识别",anonymous:"匿名",attention:"待核实",history:"映射记录"};
const clients:Record<string,string>={mini:"小程序",app:"App",browser:"浏览器",service:"服务客户端",bot:"爬虫",scanner:"扫描工具",script:"脚本"};
const time=(d:Date)=>new Date(d).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai",hour12:false});
const rank=(list:{value:string;count:number}[])=>list.map(x=>(clients[x.value]??x.value)+" × "+x.count).join("、")||"未观测";
type WriteResult={sourceId?:string;token?:string;added?:number;duplicates?:number};
export function UserBehavior(){
  type Asset={id:string;host:string;serviceName:string|null};
  const [assets,setAssets]=useState<Asset[]>();
  const [selected,select]=useState(""),[search,filter]=useState(""),[error,fail]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    const timer=setTimeout(()=>{
      apiFetch<{assets:Asset[]}>("/api/v1/assets?"+new URLSearchParams({view:"options",limit:"200",search}),{signal:c.signal})
        .then(r=>{if(!c.signal.aborted){setAssets(r.assets);fail("");}})
        .catch(()=>{if(!c.signal.aborted)fail("读取资产失败，请刷新后重试。");});
    },search?200:0);
    return ()=>{clearTimeout(timer);c.abort();};
  },[search]);
  const current=assets?.find(a=>a.id===selected)??assets?.[0];
  return <div className="space-y-3">
    <div className={box}>
      <div className="flex flex-wrap items-center gap-2">
        <Input size="sm" aria-label="筛选服务资产" containerClassName="w-full sm:w-56" placeholder="搜索域名或服务名" value={search}
          onChange={event=>{filter(event.target.value);setAssets(undefined);select("");fail("");}}/>
        {current&&assets&&<Select size="sm" ariaLabel="分析资产" className="w-full sm:w-72" value={current.id} onChange={select}
          options={assets.map(a=>({value:a.id,label:a.serviceName?a.serviceName+" · "+a.host:a.host}))}/>}
      </div>
      <p className={muted}>查看谁访问了业务、读取了哪些敏感数据，以及访问是否符合已核实的权限。未接入身份来源时，只能查看匿名指纹和访问汇总。</p>
    </div>
    {error?<p role="alert">{error}</p>:current?<IdentityPanel key={current.id} assetId={current.id}/>:<p role="status">{assets?"没有匹配的资产":"正在读取资产…"}</p>}
  </div>;
}

function IdentityPanel({assetId}:{assetId:string}){
  const url="/api/v1/identities?assetId="+encodeURIComponent(assetId);
  const [manage,expand]=useState(false),[busy,save]=useState(false);
  const [page,turn]=useState(1),[revision,refresh]=useState(0);
  const [view,choose]=useState("all"),[q,query]=useState(""),[text,edit]=useState("");
  const [data,set,paging]=usePageData<IdentityReport>(page,url,view,q,revision),[error,fail]=useState(""),[message,info]=useState("");
  const [issuer,name]=useState(""),[kind,type]=useState("sso"),[sourceId,select]=useState("");
  const [binding,setBinding]=useState<{id:string;issuer:string;records:unknown[]}>();
  const [token,show]=useState(""),[draft,fill]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    apiFetch<IdentityReport>(url+"&"+new URLSearchParams({view,q,page:String(page)}),{signal:c.signal})
      .then(r=>{if(!c.signal.aborted)set(r);})
      .catch(e=>{if(!c.signal.aborted){set(undefined);fail(e instanceof Error?e.message:"读取失败");}});
    return ()=>c.abort();
  },[url,view,q,page,revision]);
  const source=data?.sources.find(s=>s.id===sourceId)??data?.sources[0];
  const sourceName=(id:string)=>data?.sources.find(s=>s.id===id)?.issuer;
  const node=(id:string)=>data?.agents.find(a=>a.id===id)?.name??id;
  const business=(id:string)=>data?.businesses.find(b=>b.id===id)?.name??id;
  async function write(action:string,params:object){
    save(true);fail("");info("");show("");
    try{
      const r=await apiFetch<WriteResult>(url,{method:"POST",body:JSON.stringify({action,...params})});
      if(r.sourceId){select(r.sourceId);name("");}
      if(r.token)show(r.token);
      if(r.added!==undefined){fill("");choose("known");query("");edit("");}
      info(r.added===undefined?"已更新":"新增 "+r.added+" 条，跳过重复 "+r.duplicates+" 条");
      turn(1);refresh(n=>n+1);
    }catch(e){fail(e instanceof Error?e.message:"保存失败");}
    finally{save(false);}
  }
  const record=(b:IdentityBinding)=><div className={box+" break-all"} key={b.id}>
    <div className="flex flex-wrap items-center gap-2">
      <strong>{sourceName(b.sourceId)} / {b.subject}</strong>
      <span>{b.channel==="push"?"认证源推送 · 高可信":"人工核对 · 中可信"}</span>
      <span>{b.revokedAt?"已撤销 "+time(b.revokedAt):+new Date(b.expiresAt)<=Date.now()?"已到期":+new Date(b.startsAt)>Date.now()?"待生效":"生效中"}</span>
    </div>
    <p>{b.organization} / {b.department} / {b.position} · 证据 {b.evidence}</p>
    <p className={muted}>{node(b.agentId)} · {b.actor} · {time(b.startsAt)} 至 {time(b.expiresAt)}</p>
    <p>允许 {b.allowed.map(business).join("、")||"—"}　禁止 {b.denied.map(business).join("、")||"—"}　其他权限未知</p>
    {!b.revokedAt&&<ConfirmButton compact disabled={busy} title="撤销映射？" target={sourceName(b.sourceId)+" · "+b.subject}
      description="对应历史访问将恢复匿名，原记录保留。" confirmLabel="撤销映射"
      onConfirm={()=>void write("revoke",{sourceId:b.sourceId,evidence:b.evidence})}>撤销映射</ConfirmButton>}
  </div>;
  const summary=data?.summary;
  return <section className={box+" text-xs leading-relaxed"}>
    <h3 className="text-sm font-semibold">主体画像与权限</h3>
      <p className={muted}>本资产近 30 天的 API 与文件访问 · 北京时间。仅凭认证证据关联账号，同一出口 IP 下的访问独立核对。终端按客户端类型统计。</p>
      <div className="flex flex-wrap gap-2">{Object.entries(tabs).map(([k,v])=><button className={control} aria-pressed={view===k}
        key={k} onClick={()=>{choose(k);turn(1);query("");edit("");fail("");}}>{v}</button>)}
        <button className={control} aria-pressed={manage} onClick={()=>{expand(!manage);show("");}}>接入身份来源</button>
      </div>
      {summary&&<div className="grid grid-cols-2 gap-3 rounded-lg bg-slate-50 p-3 dark:bg-slate-900 sm:grid-cols-4">
        {[["识别账号",summary.accounts],["关联访问",summary.known+" / "+summary.visits],["无可用指纹",summary.unidentified],["待核实账号",summary.attention]].map(([k,n])=>
          <div key={k}><div className={muted}>{k}</div><strong className="text-base tabular-nums">{n}</strong></div>)}
      </div>}
      {summary?.truncated&&<p>本次仅统计最新 30,000 条，较早记录未纳入。</p>}
      {error&&<p role="alert" className="text-rose-500">{error}</p>}
      {message&&<p role="status" className="text-cyan-600 dark:text-cyan-400">{message}</p>}
      {manage&&data&&<div className={box}>
        <form className="flex flex-wrap items-center gap-2" onSubmit={e=>{e.preventDefault();void write("create",{issuer,kind});}}>
          <Select value={kind} onChange={type} ariaLabel="来源类型" options={[{value:"sso",label:"统一认证"},{value:"business",label:"业务账号"}]}/>
          <Input placeholder="来源名称" required value={issuer} maxLength={48} onChange={e=>name(e.target.value)}/>
          <button className={control} disabled={busy}>新增来源</button>
        </form>
        {source&&<>
          <Select value={source.id} onChange={v=>{select(v);show("");fill("");}} ariaLabel="映射来源"
            options={data.sources.map(s=>({value:s.id,label:s.issuer+" · "+(s.kind==="sso"?"统一认证":"业务账号")}))}/>
          <details className="space-y-2 break-all">
            <summary className="cursor-pointer">自动推送 · {source.tokenUntil?"密钥到期 "+time(source.tokenUntil):"未开启"}</summary>
            <p>POST {appPath(url)} · sourceId 为 {source.id}。使用 HTTPS，按操作指南配置来源专用 Bearer 密钥。停用推送保留已核实的映射。</p>
            {source.tokenUntil?<ConfirmButton compact disabled={busy} title="轮换推送密钥？" target={source.issuer}
              description="重新签发后原密钥立即失效。" confirmLabel="轮换密钥"
              onConfirm={()=>void write("rotate",{sourceId:source.id})}>轮换推送密钥</ConfirmButton>:
              <button className={control} disabled={busy} onClick={()=>void write("rotate",{sourceId:source.id})}>签发推送密钥</button>}
            {source.tokenUntil&&<ConfirmButton compact disabled={busy} title="停用自动推送？" target={source.issuer}
              description="停用后将不再接收自动推送，已核实的映射保留。" confirmLabel="停用推送"
              onConfirm={()=>void write("disable",{sourceId:source.id})}>停用推送</ConfirmButton>}
          </details>
          {token&&<div className="space-y-2"><p>仅展示一次，90 天有效。请安全交付给认证服务。</p>
            <Input readOnly value={token} onFocus={e=>e.target.select()}/><button className={control} onClick={()=>show("")}>已保存，隐藏</button></div>}
          <details className="space-y-1 break-all"><summary className="cursor-pointer">查看采集节点和业务编号</summary>
            {[...data.agents,...data.businesses].map(x=><p key={x.id}>{x.name} · {x.id}</p>)}</details>
          <p>仅导入已核对的账号编号和凭据指纹。禁止填写密码、令牌或 Cookie。未列出的业务权限未知。</p>
          <Textarea rows={6} aria-label="映射 JSON" placeholder="粘贴操作指南中的 JSON 数组，或从匿名指纹选择「核对映射」" value={draft} onChange={e=>fill(e.target.value)}/>
          <button disabled={busy||!draft.trim()} className={control} onClick={()=>{
            let records:unknown;
            try{records=JSON.parse(draft);}catch{fail("请输入有效的 JSON 数组");return;}
            if(!Array.isArray(records)||records.some(x=>!x?.subject||!x?.evidence)){fail("请补齐账号与证据编号");return;}
            setBinding({id:source.id,issuer:source.issuer,records});
          }}>确认导入映射</button>
          {binding&&<ConfirmDialog title="确认导入映射？" target={binding.issuer+" · "+binding.records.length+" 条"}
            description="请确认已核对账号、有效期与业务权限。" confirmLabel="确认导入"
            onDismiss={()=>setBinding(undefined)} onConfirm={()=>void write("bind",{sourceId:binding.id,records:binding.records})}/>}
        </>}
      </div>}
      {!data&&!error&&<p>正在汇总访问…</p>}
      <form className="flex items-center gap-2" onSubmit={e=>{e.preventDefault();turn(1);query(text);fail("");refresh(n=>n+1);}}>
        <Input size="sm" value={text} maxLength={80} placeholder={view==="history"?"账号、指纹或证据编号":"账号、指纹或单位"} onChange={e=>edit(e.target.value)}/>
        <button className={control+" shrink-0"}>查询</button>
      </form>
      {data?.total===0&&<p className={muted}>{view==="known"?"尚无符合时间和指纹条件的账号映射，请先接入身份来源。":"暂无匹配记录"}</p>}
      <PageViewport page={page} pageSize={10} total={data?.total??0} loading={paging} className="space-y-3">
        {data?.history.map(record)}
      {data?.rows.map(p=><article key={p.key} className={box+" break-words"}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="break-all text-sm">{p.binding?sourceName(p.binding.sourceId)+" / "+p.binding.subject:p.actor?"匿名指纹 · "+p.actor:"无可用指纹 · 仅汇总访问"}</strong>
          <span>{p.count} 次访问 · 最近 {time(p.at)}</span>
        </div>
        {p.binding?<p>{p.binding.organization} / {p.binding.department} / {p.binding.position} · {p.sessions} 个指纹 · 最近证据{p.binding.channel==="push"?"来自推送，高可信":"经人工核对，中可信"}</p>:
          p.actor&&<div className="flex flex-wrap items-center gap-2">{node(p.agentId)}
            <button className={control} onClick={e=>{
              expand(true);show("");fail("");
              fill(JSON.stringify([{agentId:p.agentId,actor:p.actor,subject:"",evidence:"",startsAt:p.since,
                expiresAt:new Date(+new Date(p.at)+1000),allowed:[],denied:[]}],null,2));
              e.currentTarget.closest("section")?.scrollIntoView({block:"start"});
            }}>核对映射</button></div>}
        <p>敏感响应 {p.reads} 次 · 高敏字段命中 {p.sensitive} 次 · 下载 {p.downloads} 次 · 采集不完整 {p.incomplete} 次</p>
        {p.actor&&<div className={muted+" space-y-1 break-all"}>
          <p>常用时段　{rank(p.hours)}</p><p>终端类型　{rank(p.clients)}</p><p>来源 IP　{rank(p.ips)}</p></div>}
        <div className="flex flex-wrap gap-2">{p.scope.map(s=><span key={s.name+s.permission} className="rounded-md bg-slate-100 px-2 py-1 dark:bg-slate-900">
          {s.name} · {s.permission} · {s.count} 次</span>)}</div>
        {p.signals.map(s=><div key={s.reason} className="break-all rounded-lg bg-amber-500/10 p-3 text-amber-700 dark:text-amber-400">
          待核实 · {s.reason}<br/>{time(s.at)} · {s.api} · HTTP {s.status} · {s.business} · 证据 {s.evidence} · {s.ip??"来源未知"} · {clients[s.client??""]??"终端未知"}</div>)}
        {p.binding&&<details className="space-y-2"><summary className="cursor-pointer">关联证据 {p.evidenceCount} 条 · 历史参考 {p.days} 天 {p.history} 次</summary>
          <p>近 24 小时与此前至少 3 天、10 次有效访问比较。明确禁止和疑似共享单独核查。仅显示最近 8 条关联证据，全部请查映射记录。</p>
          {p.evidence.map(record)}</details>}
      </article>)}
      </PageViewport>
      {data&&<Pagination compact pageSize={10} page={page} total={data.total} onPageChange={turn}/>}
  </section>;
}
