import {useState} from "react";
import {CheckCheck} from "lucide-react";
import {stages} from "@/lib/incident-workflow";
import {ConfirmButton} from "@/components/ui/ConfirmDialog";
import {demoSecurity,services} from "./samples";
import {feeds,go,incidents,messages,type Props} from "./experience";
import {actions,active,button,Endpoint,Explorer,History,Jump,muted,Numbers,panel,primary} from "./Explorer";

export function Events({id,state,change,alerts=false}:Props & {alerts?:boolean}) {
  const all=incidents(state);
  const [closed,setClosed]=useState(all.some(t=>t.id===id && t.stage==="closed"));
  const open=all.filter(t=>t.stage!=="closed");
  const [pick,setPick]=useState(id);
  const target=services.find(s=>s.id===id);
  if(target && !all.some(t=>t.id===id)) return <div className={panel+" space-y-4 p-5"}>
    <p>{target.name}当前没有关联{alerts?"告警":"事件"}。</p>
    <Jump tab={alerts?"alerts":"incidents"}>查看全部</Jump>
  </div>;
  const items=alerts?all:all.filter(t=>closed===(t.stage==="closed"));
  return <Explorer key={String(closed)} id={pick} empty={closed?"暂无已结案事件":"当前事件均已结案"}
    toolbar={<Jump tab="attack-attempts">查看攻击尝试</Jump>} items={items.map(t=>{
      const {id:key,service:s,stage,risk}=t;
      function move(next:typeof stage,action:string) {
        change(key,action,{stages:{...state.stages,[key]:next},
          flags:{...state.flags,["claimed_"+key]:true,["read_"+key]:true}});
        setPick(key);
        setClosed(next==="closed");
      }
      const ignored=feeds.some(f=>f.service.id===key && state.flags["ignored_"+f.id]);
      const ack=state.flags["ack_"+key];
      const reason=s.failures?"近 5 分钟订单查询返回 213 次 5xx，物流跟踪依赖此接口。":risk.reason;
      return {id:key,name:t.title,summary:s.name+" · "+(t.assignee??"待分派"),
        status:alerts?(ignored?"已忽略":risk.done&&!s.failures?"信号已结束":ack?"已接收":"告警中"):stages[stage],
        detail:<>
          <Endpoint service={s}/>
          <Numbers values={[["业务",s.name],["负责人",t.assignee??"待分派"],["事件进度",stages[stage]]]}/>
          <ol className="ml-1 space-y-4 border-l border-cyan-600/40 pl-5">
            <li><h3 className={muted}>首次发现 · 10 分钟前</h3>{reason}</li>
            <li><h3 className={muted}>关联证据 · 5 分钟前</h3>{s.failures?"网关出现上游响应超时，尚需核对订单服务日志。":risk.field+" · HTTP "+risk.http}</li>
            <li><h3 className={muted}>排查建议</h3>{risk.remediation}</li>
          </ol>
          <div className={actions}>
            {alerts?<>{!ignored&&!ack&&<button className={primary} onClick={()=>change(key,"已接收告警",{flags:{...state.flags,["ack_"+key]:true}})}>接收告警</button>}
              <Jump tab="incidents" id={key}>查看关联事件</Jump></>:
              <>
                {stage==="pending"&&<button className={primary} onClick={()=>move("working","已认领事件")}>认领事件</button>}
                {stage==="working"&&<button className={primary} onClick={()=>move("watching","进入恢复观察")}>开始恢复观察</button>}
                {stage==="watching"&&<button className={button} onClick={()=>move("working","恢复观察中断，继续处置")}>继续处置</button>}
                {stage!=="closed"&&<ConfirmButton title="手动结案" target={t.title} description="本次演示保留原告警与证据。新的独立信号仍可触发事件。"
                  confirmLabel="确认结案" onConfirm={()=>move("closed","已手动结案，保留告警")}>手动结案</ConfirmButton>}
                <Jump tab="alerts" id={key}>告警明细</Jump>
              </>}
            <Jump tab="facts" id={key}>查看风险事实</Jump>
            <Jump tab="topology" id={key}>业务依赖</Jump>
            {s.failures>0&&<Jump tab="assets" id={key}>定位 5xx 接口</Jump>}
          </div>
          <History state={state} target={key}/>
        </>};
    })}>
    {!alerts&&<div className={actions}>
      <button className={button+active} aria-pressed={!closed} onClick={()=>setClosed(false)}>未结事件 {open.length}</button>
      <button className={button+active} aria-pressed={closed} onClick={()=>setClosed(true)}>已结案 {all.length-open.length}</button>
    </div>}
  </Explorer>;
}

export function Inbox({id,state,change}:Props) {
  const unread=messages.filter(m=>!state.flags["read_"+m.id]);
  return <Explorer id={id} toolbar={<button className={button} disabled={!unread.length}
    onClick={()=>change("inbox","全部已读",{flags:{...state.flags,...Object.fromEntries(unread.map(m=>["read_"+m.id,true]))}})}>
    <CheckCheck size={16}/>全部已读 · {unread.length}</button>}
    items={messages.map(m=>({...m,status:state.flags["read_"+m.id]?"已读":"未读",summary:m.text,detail:<>
      <p>{m.text}</p>
      <button className={primary} onClick={()=>{
        change("inbox","已读",{flags:{...state.flags,["read_"+m.id]:true}});
        go("incidents",m.id);
      }}>查看事件</button>
    </>}))}/>;
}

export function External({id,state,change}:Props) {
  const {flags}=state;
  return <Explorer id={id} toolbar={<Jump tab="engines">规则库与检测引擎</Jump>} items={feeds.map(f=>{
    const ignored=flags["ignored_"+f.id];
    const linked=flags["linked_"+f.id];
    return {id:f.id,name:f.name,summary:f.source+" · "+f.code,search:f.service.host+" "+f.ip,
      status:ignored?"已忽略":linked?"已关联事件":f.id==="probe"?"观察中":"待核对",detail:<>
        <Endpoint service={f.service}/>
        <Numbers values={[["来源 IP",f.ip],["来源",f.source],["近 24 小时",f.hits+" 次"]]}/>
        <p className="break-all"><code>{f.code}</code> · {f.evidence}</p>
        <div className={actions}>
          {f.id!=="probe"&&!linked&&!ignored&&<button className={primary}
            onClick={()=>change(f.service.id,"核对第三方告警并创建关联事件",{flags:{...flags,["linked_"+f.id]:true}})}>核对并关联事件</button>}
          {!ignored&&<button className={button} onClick={()=>change(f.service.id,linked?"已忽略唯一外部信号，关联事件自动结案":"已忽略本组告警",
            {flags:{...flags,["ignored_"+f.id]:true}})}>忽略本组</button>}
          {linked&&<Jump tab="incidents" id={f.service.id}>查看关联事件</Jump>}
          <Jump tab="attack-events" id={f.service.id}>分析来源</Jump>
          <Jump tab="assets" id={f.service.id}>核对接口</Jump>
        </div>
        <History state={state} target={f.service.id}/>
      </>};
  })}/>;
}

export function Attacks({id}:{id:string}) {
  const data=demoSecurity();
  const [hour,setHour]=useState<number>();
  const point=hour===undefined?undefined:data.attackHours[hour];
  const [impact,showImpact]=useState(id==="impact");
  return <Explorer id={id} empty="近 24 小时未发现已证实影响的攻击。"
    toolbar={<button className={button+active} aria-pressed={impact} onClick={()=>showImpact(!impact)}>仅已证实影响</button>}
    items={impact?[]:feeds.map(f=>({id:f.service.id,name:f.ip,summary:f.service.name+" · "+f.name,
      status:f.id==="crs"?"已拦截":"未见成功证据",detail:<>
        <Endpoint service={f.service}/><p>{f.evidence}</p>
        <div className={actions}>
          <Jump tab="external-alerts" id={f.id}>来源规则与命中次数</Jump>
          {f.id!=="probe"&&<Jump tab="attack-attempts" id={f.service.id}>查看尝试证据</Jump>}
        </div>
      </>}))}>
    <div className={panel+" space-y-3 p-5"}>
      <Numbers values={[[point?"该小时攻击记录":"近 24 小时攻击记录",point?point.attempts+point.blocked:data.attacks],["已拦截",point?.blocked??data.blocked],["已证实影响",data.impacts]]}/>
      <div className="flex h-24 gap-1">{data.attackHours.map((h,i)=><button key={i} className="flex flex-1 flex-col justify-end rounded-sm hover:bg-cyan-500/10 aria-pressed:bg-cyan-500/10"
        aria-pressed={hour===i} aria-label={24-i+" 小时前，共 "+(h.attempts+h.blocked)+" 次"} onClick={()=>setHour(hour===i?undefined:i)}>
        <span className="w-full rounded-t-sm bg-amber-400" style={{height:h.attempts*4+"%"}}/>
        <span className="w-full bg-cyan-600" style={{height:h.blocked*4+"%"}}/>
      </button>)}</div>
      <p className={muted}>{hour===undefined?"近 24 小时":24-hour+" 小时前"} · 蓝色为已拦截，黄色为未见成功证据。点击柱形查看时段汇总，下方为全天典型来源。</p>
    </div>
  </Explorer>;
}

export function Guard({state,change}:Props){
  const target="192.0.2.28";
  const {guardAllow,guardBlock,guardBoth}=state.flags;
  const blocked=guardBlock||guardBoth;
  function decide(message:string,mode:"allow"|"nginx"|"both"|"clear"){
    change(target,message,{flags:{...state.flags,guardAllow:mode==="allow",guardBlock:mode==="nginx",guardBoth:mode==="both"}});
  }
  return <div className="h-full space-y-4 overflow-y-auto p-4">
    <div className={panel+" space-y-4 p-5"}>
      <h2 className="font-semibold">高频 SQL 注入来源 · 最近 5 分钟</h2>
      <p className={muted}>以下操作仅更新演示状态，不会连接真实入口。每个站点同一 IP 至少命中 10 次才列出。</p>
      <Numbers values={[["直连来源",target],["去重访问","16 次"],["当前策略",guardAllow?"白名单":guardBoth?"Nginx + 防火墙":guardBlock?"Nginx":"未封禁"]]}/>
      <Endpoint service={feeds[0].service}/>
      <div className={actions}>
        {!guardAllow&&!blocked&&(["nginx","both"] as const).map(mode=>{
          const name=mode==="both"?"Nginx + 防火墙":"Nginx";
          return <ConfirmButton key={mode} compact title="模拟限时封禁" target={target}
            description={"通过 "+name+" 封禁 15 分钟。请先确认来源及入口范围。"} confirmLabel="确认封禁"
            onConfirm={()=>decide(name+" 模拟封禁 15 分钟",mode)}>{name} 封禁</ConfirmButton>;
        })}
        {blocked&&<button className={button} onClick={()=>decide("提前解封","clear")}>提前解封</button>}
        <button className={button} onClick={()=>guardAllow?decide("移出白名单","clear"):decide("已加入白名单并解除限制","allow")}>{guardAllow?"移出白名单":"加入白名单"}</button>
      </div>
      <History state={state} target={target}/>
    </div>
  </div>;
}
