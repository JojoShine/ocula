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
