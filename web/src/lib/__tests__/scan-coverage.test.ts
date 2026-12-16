import { describe, expect, it } from "vitest";
import { scanCoverage } from "../scan-coverage";
import { buildScanReportMarkdown } from "../active-scanner";

const skip = { profile: "nuclei_cve", level: "warn", message: "未检测到本机 nuclei 可执行文件，已跳过 Nuclei CVE 模板扫描。" };
const job = {
  status: "completed", profiles: ["tls", "nuclei_cve"], totalTargets: 1,
  logsJson: [skip, { level: "info", profile: skip.profile, message: "完成 nuclei_cve，命中 0 项风险。" }],
};

describe("scan coverage", () => {
  it("distinguishes legacy skipped checks from successful checks with zero findings", () => {
    expect(scanCoverage(job)?.label).toBe("部分完成");
    expect(scanCoverage({ ...job, logsJson: job.logsJson.slice(1) })).toBeNull();
    expect(scanCoverage({ ...job, logsJson: null })).toBeNull();
    const report = buildScanReportMarkdown(job, [], []);
    expect(report).toContain("部分完成");
    expect(report).not.toMatch(/nuclei/i);
    expect(report).toContain("跳过");
    expect(report).not.toContain("本次自查未发现风险项");
  });
  it("counts skips per target and keeps failed or cancelled jobs intact", () => {
    const only = { ...job, profiles: ["nuclei_cve"], totalTargets: 2 };
    expect(scanCoverage(only)?.label).toBe("部分完成");
    expect(scanCoverage({ ...only, logsJson: [skip, skip] })?.label).toBe("全部跳过");
    for (const status of ["failed", "cancelled", "running"]) expect(scanCoverage({ ...job, status })).toBeNull();
    expect(scanCoverage({ ...job, logsJson: [{ ...skip, profile: undefined }] })).toBeNull();
  });
});
