import {categoryLabels} from "@/lib/risk-review";
import {actions,button,Explorer,History,Jump,muted,Numbers} from "./Explorer";
import {feeds,nodes,risks,type Props} from "./experience";
import {services} from "./samples";

const engines=[
  {name:"OWASP CRS",count:224,scope:"检查 HTTP 请求中疑似注入、跨站脚本和协议异常的特征。"},
  {name:"CrowdSec",count:38,scope:"汇总同一来源的多次请求，识别路径枚举、机器人和重复登录尝试。"},
  {name:"Suricata",count:1462,scope:"结合网络流量与协议特征识别异常连接及匹配的威胁特征。"},
];

export function Rules({state,id,change,engine=false}:Props & {engine?:boolean}) {
  if(engine) return <Explorer id={id} items={engines.map(e=>{
    const sample=feeds.find(f=>f.source===e.name)!;
    const key="update_"+sample.id;
    return {id:sample.id,name:e.name,summary:e.count.toLocaleString("zh-CN")+" 条模拟规则",status:"运行中",detail:<>
      <p>{e.scope}</p>
      <Numbers values={[["已启用规则（模拟）",e.count.toLocaleString("zh-CN")],["近 24 小时命中",sample.hits],["最近同步",state.flags[key]?"刚刚":"1 小时前"]]}/>
      <p className="break-all">{sample.code} · {sample.name}</p>
      <div className={actions}>
        <button className={button} onClick={()=>change(key,"模拟更新通过，已校验规则库",{flags:{...state.flags,[key]:true}})}>模拟更新规则库</button>
        <Jump tab="external-alerts" id={sample.id}>查看第三方告警</Jump>
      </div>
      <History state={state} target={key}/>
    </>};
  })}/>;
  return <Explorer id={id} toolbar={<Jump tab="engines">第三方引擎</Jump>} items={risks(state).map(r=>{
    const key="observe_"+r.id;
    const observing=state.flags[key];
    return {id:r.id,name:r.name,status:observing?"仅观察":"按规则研判",summary:r.code,detail:<>
      <p className="break-all font-mono text-xs">{r.code}</p>
      <p>{categoryLabels[r.category]} · {r.reason}</p>
      <p className={muted}>演示配置仅用于预览后续处理方式，已留存的记录不变。</p>
      <div className={actions}>
        <button className={button} onClick={()=>change(key,observing?"恢复默认策略":"仅观察后续命中",{flags:{...state.flags,[key]:!observing}})}>
          {observing?"恢复默认策略":"切换为仅观察"}</button>
        <Jump tab="facts" id={r.id}>查看命中样本</Jump>
      </div>
      <History state={state} target={key}/>
    </>};
  })}/>;
}

export function Outbound({id,state,change}:Props) {
  return <Explorer id={id} items={nodes.map((node,i)=>{
    const key="allow_"+node.id;
    const allowed=state.flags[key];
    const host=["settlement","notify","log"][i]+".example.com";
    return {id:node.id,name:host,summary:node.name+" · TCP 443",status:allowed?"已加入白名单":"待核对",detail:<>
      <p className="break-all font-mono">{node.ip} → {host}:443</p>
      <Numbers values={[["近 24 小时连接",[412,83,1440][i]],["发送流量",[81,16,230][i]+" MiB"],["协议","HTTPS"]]}/>
      <p>首次发现该外联目标。请与业务负责人核对用途和接收方。</p>
      <div className={actions}>
        <button className={button} onClick={()=>change(key,allowed?"移出外联白名单":"已按主机与目标加入白名单",{flags:{...state.flags,[key]:!allowed}})}>
          {allowed?"移出白名单":"加入白名单"}</button>
        <Jump tab="devices" id={node.id}>来源主机</Jump><Jump tab="network">流量趋势</Jump>
      </div>
      <History state={state} target={key}/>
    </>};
  })}/>;
}

export function Members({id,state,change}:Props) {
  return <Explorer id={id} items={["林晓","周宁","陈一"].map((name,i)=>{
    const key="user-"+i;
    const enabled=!state.flags[key];
    const group=state.teams[key]??["交易组","用户组","服务组"][i];
    return {id:key,name,summary:group+" · "+(i===0?"事件负责人":"协作成员"),status:enabled?"已启用":"已停用",detail:<>
      <label className={actions}>可访问的业务组
        <select className={button+" bg-transparent"} value={group} onChange={e=>{
          change(key,"业务范围更新为"+e.target.value,{teams:{...state.teams,[key]:e.target.value}});
        }}>
          {[...new Set(services.map(s=>s.owner))].map(team=><option key={team}>{team}</option>)}
        </select>
      </label>
      <div className={actions}>{enabled?services.filter(s=>s.owner===group).map(s=><Jump key={s.id} tab="businesses" id={s.id}>{s.name}</Jump>):"已暂停全部业务访问"}</div>
      <button className={button} onClick={()=>change(key,enabled?"已停用模拟成员":"已恢复模拟成员",{flags:{...state.flags,[key]:enabled}})}>
        {enabled?"停用成员":"恢复成员"}</button>
      <History state={state} target={key}/>
    </>};
  })}/>;
}

export function EastWest({id,state,change}:Props){
  return <Explorer id={id} items={nodes.map((node,i)=>{
    const key="dependency_"+node.id,allowed=state.flags[key];
    const target=["订单数据库","会员缓存","结算服务"][i],port=[5432,6379,8443][i];
    return {id:node.id,name:target,summary:node.name+" → TCP "+port,status:allowed?"已授权":"新增关系待确认",detail:<>
      <p className="break-all font-mono">{node.name} → 10.0.2.{i+1}:{port}</p>
      <Numbers values={[["可学习窗口",[34,21,16][i]],["发送流量",[12,4,5][i]+" MiB"],["接收流量",[93,17,12][i]+" MiB"]]}/>
      <p>核对业务依赖后再授权。策略仅用于提醒，保留后续基线偏离提示。</p>
      <div className={actions}>
        <button className={button} onClick={()=>change(key,allowed?"恢复待确认":"已授权模拟依赖",{flags:{...state.flags,[key]:!allowed}})}>
          {allowed?"恢复待确认":"授权此依赖"}</button>
        <Jump tab="devices" id={node.id}>来源主机</Jump><Jump tab="baselines">行为基线</Jump>
      </div>
      <History state={state} target={key}/>
    </>};
  })}/>;
}
