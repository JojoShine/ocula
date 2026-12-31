import { expect, it } from "vitest";
import { BUILTIN_RISK_RULES } from "../../../prisma/seed";
import { GET } from "./route";

it("opens with security coverage and keeps only the three essential workflows", async () => {
  const chapters: {label:string; content:string}[] = await (await GET()).json();
  expect(chapters.map(c=>c.label)).toEqual(["安全能力","接入业务","排查异常","处置风险"]);
  const first=chapters[0].content;
  const active=BUILTIN_RISK_RULES.filter(r=>r.code.startsWith("ACTIVE_")).length;
  expect(first).toContain(`${BUILTIN_RISK_RULES.length-active} 条被动`);
  expect(first).toContain(`${active} 条主动`);
  for(const name of ["BIOS","CVE","CrowdSec","Sigma","OWASP CRS","ZAP","Suricata","MalwareBazaar","ThreatFox","URLhaus","YARA"]){
    expect(first).toContain(name);
  }
  for(const c of chapters)expect(c.content).not.toMatch(/```|!\[|\.md\)/);
});

it("shows new administrators where to configure collection, detection and notifications", async () => {
  const chapters: { label: string; content: string }[] = await (await GET()).json();
  const setup = chapters.find(chapter => chapter.label === "接入业务")?.content;
  for (const entry of [
    "新建业务系统", "添加设备", "部署与维护", "一次性安装码", "节点与健康 → 采集设置",
    "HTTP 端口管理", "Npcap 驱动", "过滤报文上报", "Suricata · 实时", "主机文件检查",
    "加密保存并同步", "NVD_API_KEY", "/opt/ocula/.env", "告警明细 → 邮件告警",
    "通知邮箱", "OCULA_INCIDENT_WEBHOOK",
  ]) {
    expect(setup).toContain(entry);
  }
});
