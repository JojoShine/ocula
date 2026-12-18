import type { Quality } from "./collection-quality";

type Samples = Pick<Quality["counts"], "total" | "logs" | "network" | "both" | "status" | "ip">;
type NodeState = Pick<Quality["nodes"][number], "state" | "name" | "reason">;

export function collectionScore(c: Samples, nodes: NodeState[]) {
  const sources = {
    logs: c.logs - c.both,
    network: c.network - c.both,
    both: c.both,
    unknown: c.total - c.logs - c.network + c.both,
  };
  const assessed = nodes.filter(n => !["数据不足", "启动中", "暂无流量", "未知"].includes(n.state));
  const healthy = assessed.filter(n => n.state === "正常").length;
  const issues = assessed.filter(n => n.state !== "正常");
  const waiting = nodes.length - assessed.length;
  const offline = issues.find(n => n.state === "离线" || n.state === "已吊销");
  const first = offline ?? issues[0];

  function dimension(label: string, weight: number, count: number, total: number, description: string, advice: string) {
    // Round each contribution first so the visible points add up to the displayed total.
    const points = total ? Math.round(weight * count / total * 10) / 10 : null;
    return { label, weight, count, total, description, advice, points };
  }
  const rows = [
    dimension("节点运行", 40, healthy, assessed.length,
      nodes.length ? `${healthy} 个节点正常` + (issues.length ? `，${issues.length} 个需检查` : "") + (waiting ? `，${waiting} 个待判断` : "") : "尚未关联采集节点",
      first ? `${first.name} · ${first.reason}。请在下方检查节点和日志源。` : "在业务系统中关联采集节点，并等待节点上报运行状态。"),
    dimension("采集渠道", 20, c.total - sources.unknown, c.total,
      `${sources.unknown.toLocaleString("zh-CN")} 次请求没有标明来自日志还是旁路`,
      "核对 Agent 版本和上报方式，旧记录可能缺少渠道信息。"),
    dimension("响应状态", 20, c.status, c.total,
      `${(c.total - c.status).toLocaleString("zh-CN")} 次请求没有 HTTP 状态码`,
      "检查日志格式是否包含状态码，以及旁路能否看到响应。"),
    dimension("来源地址", 20, c.ip, c.total,
      `${(c.total - c.ip).toLocaleString("zh-CN")} 次请求没有来源 IP`,
      sources.logs ? "先核对仅来自日志的请求。日志可能没有来源地址，可检查旁路是否覆盖对应端口。" : "核对采集节点上报的连接对端和来源地址，旧记录可能缺少 IP。"),
  ];
  const score = assessed.length && c.total ? Math.round(rows.reduce((sum, row) => sum + (row.points ?? 0), 0) * 10) / 10 : null;
  const grade = score === null ? "暂不评分" : score >= 90 ? "良好" : score >= 75 ? "有待改善" : "需优先排查";
  const gap = rows.slice(1).filter(row => row.count < row.total)
    .sort((a, b) => (b.weight - (b.points ?? 0)) - (a.weight - (a.points ?? 0)))[0];

  let headline = "采集节点正常，三项请求信息均已记录";
  let advice = "可继续核对哪些接口和端口尚未看到请求，确认是否符合业务预期。";
  if (first) {
    headline = `${issues.length} 个节点需要检查`;
    advice = rows[0].advice;
  } else if (!assessed.length) {
    headline = nodes.length ? "节点状态尚未确定" : "尚未关联采集节点";
    advice = nodes.length ? "等待节点上报有效的采集计数，再刷新查看。" : rows[0].advice;
  } else if (!c.total) {
    headline = "近 24 小时没有收到请求";
    advice = "先确认业务是否有访问，再核对端口、日志进度和旁路状态。";
  } else if (gap) {
    headline = gap.description;
    advice = gap.advice;
  } else if (waiting) {
    headline = `${waiting} 个节点还需等待上报`;
    advice = "当前仅评估已有明确状态的节点。请核对最近上报时间。";
  }
  return { rows, score, grade, headline, advice, sources, waiting, healthy, issues };
}
