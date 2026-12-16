// Historical jobs logged both the skip warning and a misleading zero-hit completion.
export function scanCoverage(job: { status?: unknown; profiles?: unknown; totalTargets?: unknown; logsJson?: unknown }) {
  const { profiles, logsJson } = job;
  if (job.status !== "completed" || !Array.isArray(logsJson) || !Array.isArray(profiles)) return null;
  const skips = logsJson.filter(e => e?.level === "warn" && profiles.includes(e.profile) &&
    typeof e.message === "string" && e.message.includes("跳过"));
  if (!skips.length) return null;

  const all = typeof job.totalTargets === "number" && skips.length === profiles.length * job.totalTargets;
  return {
    label: all ? "全部跳过" : "部分完成",
    note: `有 ${skips.length} 次检查已跳过，详见原始任务日志。`,
  };
}
