import {useState} from "react";
import {CheckCircle2,Play} from "lucide-react";
import {categoryLabels} from "@/lib/risk-review";
import {actions,button,Endpoint,Explorer,History,Jump,muted,Numbers,primary} from "./Explorer";
import {incidents,nodeFor,nodes,risks,type Props} from "./experience";
import {findings,inventory,services} from "./samples";
import {Packet} from "./Review";

export function Assets({id,state,business=false}:Props & {business?:boolean}) {
  const events=incidents(state);
  return <Explorer id={id} toolbar={business?<Jump tab="topology">业务拓扑</Jump>:<>
    <Jump tab="field-review">敏感数据治理</Jump><Jump tab="graph">关联溯源</Jump>
  </>} items={risks(state).map(row=>{
    const s=row.service;
    const node=nodeFor(s.id);
    const event=events.find(t=>t.id===row.id);
    const upstream=(inventory.links??[]).filter(r=>r.callerId===s.id);
    return {id:s.id,name:business?s.name:s.method+" "+s.path,summary:business?s.owner+" · "+s.host:s.name+" · "+s.host,
      status:business?(s.failures?"运行异常":"运行正常"):s.shadow?"影子接口":"已纳管",search:s.path,detail:<>
        <Endpoint service={s}/>
        <Numbers values={[["近 5 分钟请求",s.requests.toLocaleString("zh-CN")],["5xx 响应",s.failures+" 次"],["HTTPS 耗时",s.ms+" ms"]]}/>
        <div className="space-y-2">
          <h3 className="font-semibold">{s.name} · {s.owner} · {s.importance}业务</h3>
          <p className={muted}>网关 HTTPS　→　{node.name}　→　{s.name}　·　端口 443</p>
          {upstream.map(u=><p key={u.businessId}>依赖 <Jump tab="businesses" id={u.businessId}>{services.find(a=>a.id===u.businessId)?.name}</Jump> · 近 24 小时调用 {u.requests.toLocaleString("zh-CN")} 次</p>)}
        </div>
        {s.failures>0&&<div className="space-y-2 rounded-lg border border-amber-500/30 bg-amber-500/5 p-4">
          <h3 className="font-semibold">5xx 错误明细 · {(100*s.failures/s.requests).toFixed(2)}%</h3>
          <p>504 网关超时　186 次　·　500 服务异常　27 次</p>
          <p className={muted}>网关与应用双端观测 426 条，按请求去重后 213 次。建议核对上游耗时与应用异常日志。</p>
        </div>}
        {!business&&<Packet row={row}/>}
        <section className="space-y-2"><h3 className={muted}>关联记录</h3>
          <Jump tab="facts" id={s.id}>{row.done?"已处置":categoryLabels[row.category]} · {row.name}</Jump>
          {event&&<p><Jump tab="incidents" id={s.id}>{event.stage==="closed"?"已结案":"业务事件"} · {event.title}</Jump></p>}
        </section>
        <div className={actions}>
          {business?<><Jump tab="assets" id={s.id}>API 资产</Jump><Jump tab="topology" id={s.id}>业务拓扑</Jump>
            <Jump tab="devices" id={node.id}>主机设备</Jump><Jump tab="monitors" id={s.id}>服务监控</Jump></>:
            <><Jump tab="businesses" id={s.id}>业务详情</Jump><Jump tab="behavior" id={s.id}>行为分析</Jump>
              <Jump tab="graph" id={s.id}>关联溯源</Jump><Jump tab="scans" id={s.id}>主动自查</Jump></>}
        </div>
      </>};
  })}/>;
}

export function Machines({id,state,change,agent=false}:Props & {agent?:boolean}) {
  return <Explorer id={id} toolbar={<Jump tab="network">网络流量</Jump>} items={nodes.map(n=>{
    const key="checked_"+n.id;
    return {id:n.id,name:n.name,status:agent?"统一 Agent · 在线":"主机正常",summary:n.ip+" · "+n.scope,detail:<>
      <p>{n.ip} · Linux amd64 · {n.source}</p>
      {agent?<Numbers values={[["Agent 版本","0.5.12"],["近 5 分钟",n.rate],["采集丢包","0%"]]}/>:
        <Numbers values={[["CPU",n.cpu+"%"],["内存",n.memory+"%"],["网络延迟",n.latency+" ms"]]}/>}
      <section className="space-y-3">
        <h3 className="font-semibold">{agent?"采集质量":"主机资源"}</h3>
        {(agent?[["链路关联率",98],["解析成功率",99.8]] as const:[["CPU 使用率",n.cpu],["内存使用率",n.memory]] as const).map(([label,value])=>
          <div key={label}><p className={muted}>{label} · {value}%</p>
            <div className="mt-1 h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"><div className="h-full rounded-full bg-cyan-600" style={{width:value+"%"}}/></div>
          </div>)}
      </section>
      <div className={actions}>{services.filter(s=>nodeFor(s.id)===n).map(s=><Jump key={s.id} tab="businesses" id={s.id}>{s.name}</Jump>)}</div>
      <div className={actions}>
        <button className={button} onClick={()=>change(n.id,"模拟诊断通过",{flags:{...state.flags,[key]:true}})}>模拟健康诊断</button>
        <Jump tab={agent?"devices":"agents"} id={n.id}>{agent?"主机指标":"采集节点"}</Jump>
        <Jump tab="observations">外联分析</Jump>
      </div>
      {state.flags[key]&&<p role="status" className="flex items-center gap-2 text-teal-700 dark:text-teal-300"><CheckCircle2 size={16}/>心跳正常 · 最近一轮上报成功 · 积压 0 条</p>}
    </>};
  })}/>;
}

export function Checks({id,state,change,scan=false}:Props & {scan?:boolean}) {
  const [profile,setProfile]=useState("安全响应头");
  return <Explorer id={id} items={services.map(s=>{
    const key=scan?"scan_"+s.id+"_"+profile:"monitor_"+s.id;
    const ran=state.flags[key];
    const issue=s.id==="delivery"&&profile==="安全响应头";
    return {id:s.id,name:s.name,summary:s.host,status:scan?(ran?"已完成":"已授权"):"HTTPS · 可用",detail:<>
      <Endpoint service={s}/>
      {scan?<div className="space-y-3"><h3 className="font-medium">选择检查范围</h3>
        <div className={actions}>{["安全响应头","证书有效期","服务暴露"].map(name=>
          <button key={name} aria-pressed={profile===name} className={profile===name?primary:button} onClick={()=>setProfile(name)}>{name}</button>)}</div>
        <p className={muted}>仅对预置样例生成报告，不发起网络请求。</p>
      </div>:<>
        <Numbers values={[["近 100 次可用率","100%"],["平均耗时",s.ms+" ms"],["检查间隔","60 秒"]]}/>
        <div><h3 className={muted}>最近 30 次探测 · 按耗时显示</h3>
          <div className="mt-2 flex h-20 items-end gap-1">{Array.from({length:30},(_,i)=>
            <div key={i} className="flex-1 rounded-sm bg-teal-500/70" style={{height:Math.round(62+25*Math.sin(i*1.2+s.ms))+"%"}}/>)}</div>
        </div>
        <p>检查目标为服务健康页。健康页可用时，业务接口仍可能出现 5xx。</p>
      </>}
      <div className={actions}>
        <button className={primary} onClick={()=>change(s.id,scan?"已模拟自查 · "+profile:"模拟检查成功",{flags:{...state.flags,[key]:true}})}>
          <Play size={14}/>{scan?"运行模拟自查":"模拟检查一次"}</button>
        <Jump tab="assets" id={s.id}>接口详情</Jump>
      </div>
      {ran&&<section role="status" className="rounded-lg bg-cyan-500/5 p-4">
        {scan?(issue?<Jump tab="facts" id={s.id}>发现 1 项 · 响应头暴露版本信息</Jump>:profile+"检查完成，未发现异常。"):"本次检查通过 · HTTP 200 · "+s.ms+" ms"}
      </section>}
      <History state={state} target={s.id}/>
    </>};
  })}/>;
}

export function Fields({id,state,change,baseline=false}:Props & {baseline?:boolean}) {
  return <Explorer id={id} items={findings.map(f=>{
    const s=f.service;
    const key=(baseline?"baseline_":"field_")+s.id;
    const reviewed=state.flags[key];
    return {id:s.id,name:baseline?s.name:f.label,summary:baseline?s.path:s.name+" · "+f.field,
      status:reviewed?"已复核":"待复核",detail:<>
        <Endpoint service={s}/>
        {baseline?<Numbers values={[["当前请求",s.requests],["同期中位数",s.id==="orders"?355:s.requests],["学习窗口","30 天"]]}/>:
          <Numbers values={[["敏感等级",s.shadow?"L3":"L2"],["字段路径",f.field],["脱敏样例",f.evidence]]}/>}
        <p>{f.reason}</p>
        <div className={actions}>
          <button className={button} onClick={()=>change(s.id,reviewed?"撤销复核":baseline?"已复核基线偏离":"已确认字段类型",{flags:{...state.flags,[key]:!reviewed}})}>
            {reviewed?"撤销复核":baseline?"复核偏离":"确认识别结果"}</button>
          <Jump tab="behavior" id={s.id}>查看行为趋势</Jump>
          <Jump tab="facts" id={s.id}>关联风险</Jump><Jump tab="graph" id={s.id}>数据流向</Jump>
        </div>
        <History state={state} target={s.id}/>
      </>};
  })}/>;
}
