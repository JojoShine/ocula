import React from "react";
import { BULK_MIN, DISTINCT_LIMIT } from "@/lib/bulk-evidence";
import { formatDateTime, type FactEvidenceDTO } from "@/lib/ui-types";

export function BulkEvidence({evidence,onOpen}:{
  evidence:FactEvidenceDTO; onOpen?:(id:string)=>void;
}) {
  if (!evidence.bulk) return null;
  const {phones,windowed} = evidence.bulk;
  const count = evidence.matchedCount;
  const threshold = windowed ? DISTINCT_LIMIT : BULK_MIN;
  const missingPhones = !phones?.distinct && evidence.matchedDataTypes.includes("cn_phone");
  const phonePaths = phones?.paths ?? (missingPhones && evidence.matchedDataTypes.length===1 ? evidence.matchedPaths : []);
  const metrics = [
    {label:windowed ? "5 分钟去重高敏值" : missingPhones ? "本次规则命中" : "单次响应高敏值",value:(windowed ? "至少 " : "")+count},
    {label:windowed ? "触发条件 · 同一主体" : "触发条件 · 单次响应",value:(windowed ? "> " : "≥ ")+threshold},
    ...(phones ? [
      {label:"本次手机号命中",value:phones.hits+" 次"},
      {label:"本次去重手机号"+(phones.inferred ? " · 推算" : ""),value:phones.distinct ? phones.distinct+" 个" : "未记录"},
    ] : []),
  ];
  return (
    <section className="space-y-3 rounded-lg border border-cyan-200 bg-cyan-50/50 p-3.5 text-xs text-slate-700 dark:border-cyan-900 dark:bg-cyan-950/20 dark:text-slate-300">
      <div className="flex flex-wrap items-center gap-2">
        <strong className="text-sm text-cyan-900 dark:text-cyan-100">批量读取依据</strong>
        <span>{formatDateTime(evidence.occurredAt)} · HTTP {evidence.httpStatus}</span>
        {onOpen && <button type="button" className="ml-auto font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
          onClick={()=>onOpen(evidence.id)}>{evidence.ephemeralAvailable ? "查看本次请求与响应" : "查看本次证据摘要"}</button>}
      </div>
      <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {metrics.map(m=><div key={m.label}>
          <dt>{m.label}</dt>
          <dd className="mt-1 text-base font-semibold tabular-nums text-slate-950 dark:text-white">{m.value}</dd>
        </div>)}
      </dl>
      <div className="space-y-1 leading-5">
        {phonePaths.length>0 && <p className="break-all">手机号字段 · <code>{phonePaths.join("、")}</code></p>}
        {missingPhones && <p>此证据未单独记录去重手机号数量，无法从规则命中数推算。</p>}
        <p>{windowed ? "同一主体在该接口的成功响应按指纹去重，" : missingPhones ? "本次规则计数" : "本次响应按同类高敏值去重，"}
          {count>threshold ? (windowed ? "至少" : "")+"超出阈值 "+(count-threshold)+" 个。" : "达到阈值。"}
          {phones?.distinct && windowed && phones.distinct>threshold &&
            "单看本次去重手机号，已超过阈值 "+(phones.distinct-threshold)+" 个。"}
        </p>
        {phones?.inferred ? <p>历史推算 · {phones.inferred.total} 次高敏命中减去 {phones.inferred.other} 次其他字段命中，得到 {phones.hits} 次手机号命中。关联批量响应计数为 {phones.distinct}，超过单次上报的 256 个指纹上限，按当时规则只有手机号去重计数能产生该值。号码数不能换算为人数。</p>
          : phones?.distinct && <p>按本次响应中识别到的号码去重{phones.paths.length>1 ? "，合并以上字段统计" : ""}。号码数不能换算为人数。</p>}
      </div>
    </section>
  );
}
