const definitions = [
  ["BEHAVIOR_SURGE", "接口访问量异常激增", "medium", "5 分钟请求超过 100 次且达到同类日期同时段中位数的 5 倍。", "核对发布、活动和调用方变化，按接口容量设置限流。"],
  ["BEHAVIOR_RATE", "单一来源高频访问", "medium", "观察满 7 天后，同一主体或 IP 在 1 分钟内请求超过 100 次。", "核对共享出口和定时任务，按主体设置请求配额。"],
  ["BEHAVIOR_DISTINCT", "单一主体集中读取高敏数据", "high", "同一主体 5 分钟内成功读取超过 100 个不同的 L3/L4 值。", "核对主体的数据权限、导出授权和读取范围。"],
  ["BEHAVIOR_PAGED", "同一凭据分批读取高敏数据", "low", "5 分钟内同一凭据至少 5 次不同的完整成功响应，每次 1 至 10 个高敏值，合计去重达到 30 个。默认仅观察。", "核对分页、同步任务和凭据授权范围。不同字段值数量不能换算成人数。"],
  ["BEHAVIOR_DORMANT", "沉寂接口集中恢复访问", "medium", "已有访问的接口沉寂至少 14 天，恢复后 5 分钟内请求达到 20 次。", "核对接口是否仍在使用，检查重新启用记录和访问来源。"],
  ["BEHAVIOR_ANON", "访问激增且反复匿名返回高敏数据", "critical", "达到访问激增条件，且 5 分钟内至少 5 次未鉴权成功响应含 L3/L4 数据。", "核验匿名访问权限，限制批量读取并检查响应脱敏。"],
] as const;

export type BehaviorRuleCode = typeof definitions[number][0];
export const BEHAVIOR_RULES = definitions.map(([code, name, severity, description, remediation]) => ({
  code, name, severity, description, remediation, category: "behavior_anomaly", owaspApiTag: "API4:2023", inTheWild: false,
}));

export const DAY = 86400000;
const weekend = (ms: number) => [0, 6].includes(new Date(ms + 8 * 3600000).getUTCDay());

// Sample 0 represents yesterday. Missing observations are not evidence of idle time.
export function baseline(ms: number, previous: number[]) {
  for (const days of [7, 30]) {
    const values = previous.slice(0, days).filter((n, i) => n > 0 && weekend(ms - DAY * (i + 1)) === weekend(ms));
    if (values.length < 3) continue;
    values.sort((a, b) => a - b);
    const mid = Math.floor(values.length / 2);
    return { median: (values[mid] + values[values.length - 1 - mid]) / 2, samples: values.length, days };
  }
  return null;
}

type Counts = { pages?:number; pagedValues?:number; requests: number; actor: number; ip: number; distinct: number; anonymous: number; dormant: boolean; mature: boolean };
export function analyze(c: Counts, ref: ReturnType<typeof baseline>) {
  const alerts: { code: BehaviorRuleCode; observed: number; reason: string }[] = [];
  if (c.mature && ref && c.requests > 100 && c.requests >= 5 * ref.median) {
    const reason = `5 分钟 ${c.requests} 次，近 ${ref.days} 天同期中位数 ${ref.median} 次（${ref.samples} 天），达到 ${(c.requests / ref.median).toFixed(1)} 倍`;
    alerts.push(c.anonymous >= 5
      ? { code: "BEHAVIOR_ANON", observed: c.anonymous, reason: reason + `，其中 ${c.anonymous} 次匿名成功返回高敏数据` }
      : { code: "BEHAVIOR_SURGE", observed: c.requests, reason });
  }
  const rate = Math.max(c.actor, c.ip);
  if (c.mature && rate > 100) alerts.push({ code: "BEHAVIOR_RATE", observed: rate, reason: `同一${c.actor >= c.ip ? "主体" : " IP"} 1 分钟请求 ${rate} 次` });
  if (c.distinct > 100) alerts.push({ code: "BEHAVIOR_DISTINCT", observed: c.distinct, reason: `同一主体 5 分钟成功读取至少 ${c.distinct} 个不同的高敏值` });
  if (c.distinct <= 100 && (c.pages ?? 0) >= 5 && c.pagedValues !== undefined && c.pagedValues >= 30)
    alerts.push({code:"BEHAVIOR_PAGED",observed:c.pagedValues,reason:`同一凭据 5 分钟内分批读取，${c.pages} 次不同的小批量响应含 ${c.pagedValues} 个不同高敏值。请核对分页和授权范围。`});
  if (c.dormant && c.requests >= 20) alerts.push({ code: "BEHAVIOR_DORMANT", observed: c.requests, reason: `沉寂至少 14 天后，5 分钟内收到 ${c.requests} 次请求` });
  return alerts;
}
