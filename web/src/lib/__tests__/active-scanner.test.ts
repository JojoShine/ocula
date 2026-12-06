import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  parseNucleiJsonl,
  runApiReverifyProbes,
  runExposureProbes,
  runHeadersCorsProbes,
  type ProbeStats,
} from "../active-probes";
import { computeNextWeeklyRun } from "../scan-scheduler";

const SPA_FALLBACK_HTML = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8" /><title>Ocula Mock SPA</title></head>
<body><div id="root">Welcome to Mock SPA Application</div></body>
</html>`;

describe("active-scanner & active-probes", () => {
  let server: http.Server;
  let baseUrl = "";

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = reqUrl.pathname;
      const method = (req.method ?? "GET").toUpperCase();

      if (pathname === "/.env") {
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(
          [
            "APP_ENV=production",
            "DB_PASSWORD=SuperSecret123",
            "ALIYUN_ACCESS_KEY_ID=LTAI5tTestKey000111222",
          ].join("\n")
        );
        return;
      }

      if (pathname === "/.git/config") {
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(
          [
            "[core]",
            "\trepositoryformatversion = 0",
            "\tfilemode = true",
            '\tremote "origin"',
          ].join("\n")
        );
        return;
      }

      if (pathname === "/api/v1/customers") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            total: 1,
            items: [
              {
                id: 1001,
                name: "测试客户",
                phone: "13800138000",
              },
            ],
          })
        );
        return;
      }

      if (pathname === "/") {
        if (method === "OPTIONS") {
          res.writeHead(204, {
            Allow: "GET, HEAD, OPTIONS, TRACE",
          });
          res.end();
          return;
        }

        const origin = req.headers.origin;
        const headers: Record<string, string> = {
          "Content-Type": "text/html; charset=utf-8",
        };
        if (typeof origin === "string" && origin.length > 0) {
          headers["Access-Control-Allow-Origin"] = origin;
          headers["Access-Control-Allow-Credentials"] = "true";
        }
        // Intentionally omit X-Content-Type-Options, X-Frame-Options, Content-Security-Policy
        res.writeHead(200, headers);
        res.end(SPA_FALLBACK_HTML);
        return;
      }

      // Catch-all fake 200 SPA fallback for every other path (including /actuator/env, /phpinfo.php, random 404 probe)
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(SPA_FALLBACK_HTML);
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });

    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it(
    "runExposureProbes detects /.env and /.git/config, suppresses SPA catch-all false positives, and masks all secrets",
    async () => {
      const stats: ProbeStats = { requestsSent: 0 };
      const findings = await runExposureProbes(baseUrl, undefined, stats);

      expect(stats.requestsSent).toBeGreaterThan(2);

      const hitPaths = findings.map((f) => f.path);
      expect(hitPaths).toContain("/.env");
      expect(hitPaths).toContain("/.git/config");
      expect(hitPaths).not.toContain("/actuator/env");
      expect(hitPaths).not.toContain("/phpinfo.php");
      expect(findings).toHaveLength(2);

      for (const f of findings) {
        expect(f.ruleCode).toBe("ACTIVE_SENSITIVE_EXPOSURE");
        const serialized = JSON.stringify(f);
        expect(serialized).not.toContain("SuperSecret123");
        expect(serialized).not.toContain("LTAI5tTestKey000111222");
      }

      const envFinding = findings.find((f) => f.path === "/.env");
      expect(envFinding).toBeDefined();
      expect(envFinding?.evidenceSnippet).toContain("[REDACTED]");
    },
    20_000
  );

  it(
    "runHeadersCorsProbes detects missing security headers, reflected CORS with credentials, and dangerous TRACE method",
    async () => {
      const stats: ProbeStats = { requestsSent: 0 };
      const findings = await runHeadersCorsProbes(baseUrl, undefined, stats);

      expect(stats.requestsSent).toBe(2);

      const ruleCodes = findings.map((f) => f.ruleCode);
      expect(ruleCodes).toContain("ACTIVE_SECURITY_HEADERS_MISSING");
      expect(ruleCodes).toContain("ACTIVE_CORS_MISCONFIG");
      expect(ruleCodes).toContain("ACTIVE_DANGEROUS_HTTP_METHOD");
    },
    10_000
  );

  it(
    "runApiReverifyProbes confirms unauthenticated sensitive API leak, masks phone numbers, and marks passive upgrade",
    async () => {
      const stats: ProbeStats = { requestsSent: 0 };
      const findings = await runApiReverifyProbes(
        baseUrl,
        [
          {
            id: "ep_customers_1",
            method: "GET",
            pathTemplate: "/api/v1/customers",
          },
          {
            id: "ep_post_skipped",
            method: "POST",
            pathTemplate: "/api/v1/customers",
          },
        ],
        undefined,
        stats
      );

      expect(stats.requestsSent).toBe(1);
      expect(findings).toHaveLength(1);

      const hit = findings[0];
      expect(hit.ruleCode).toBe("ACTIVE_UNAUTH_API_CONFIRMED");
      expect(hit.severity).toBe("critical");
      expect(hit.endpointId).toBe("ep_customers_1");
      expect(hit.upgradePassiveSource).toBe(true);

      const serialized = JSON.stringify(hit);
      expect(serialized).not.toContain("13800138000");
    },
    10_000
  );

  it("parseNucleiJsonl parses valid CVE JSONL lines, ignores malformed lines, and masks sensitive output", () => {
    const sampleOutput = [
      "not-json-noise-line",
      "{invalid json",
      JSON.stringify({
        "template-id": "CVE-2024-12345",
        "matched-at": "https://app.example.com/api/debug/config",
        info: {
          name: "Example Debug Config Exposure",
          severity: "CRITICAL",
          description: "Leaked DB_PASSWORD=SuperSecret123 and phone 13800138000",
          tags: ["cve", "exposure"],
        },
        "extracted-results": [
          "ALIYUN_ACCESS_KEY_ID=LTAI5tTestKey000111222",
          "13800138000",
        ],
      }),
      JSON.stringify({
        "template-id": "tech-detect-nginx",
        "matched-at": "https://app.example.com/",
        info: {
          name: "Nginx Version Info",
          severity: "info",
          tags: ["tech"],
        },
      }),
    ].join("\n");

    const findings = parseNucleiJsonl(sampleOutput);
    expect(findings).toHaveLength(2);

    const cve = findings[0];
    expect(cve.ruleCode).toBe("ACTIVE_NUCLEI_CVE_MATCH");
    expect(cve.severity).toBe("critical");
    expect(cve.path).toBe("/api/debug/config");
    expect(cve.title).toContain("CVE-2024-12345");

    const serialized = JSON.stringify(cve);
    expect(serialized).not.toContain("SuperSecret123");
    expect(serialized).not.toContain("LTAI5tTestKey000111222");
    expect(serialized).not.toContain("13800138000");

    // Non-standard Nuclei severity ("info") normalizes to "low"
    const tech = findings[1];
    expect(tech.severity).toBe("low");
  });

  it("computeNextWeeklyRun calculates in-week and next-week schedules accurately", () => {
    // 2026-12-07 is Monday (dayOfWeek = 1)
    const mondayMorning = new Date(2026, 11, 7, 2, 0, 0, 0);

    // Same day, later time (Monday 03:30) -> today
    const sameDayLater = computeNextWeeklyRun(1, 3, 30, mondayMorning);
    expect(sameDayLater.getFullYear()).toBe(2026);
    expect(sameDayLater.getMonth()).toBe(11);
    expect(sameDayLater.getDate()).toBe(7);
    expect(sameDayLater.getHours()).toBe(3);
    expect(sameDayLater.getMinutes()).toBe(30);

    // Same day, exact same time (Monday 02:00) -> next Monday (Dec 14)
    const sameDayExact = computeNextWeeklyRun(1, 2, 0, mondayMorning);
    expect(sameDayExact.getDate()).toBe(14);
    expect(sameDayExact.getHours()).toBe(2);
    expect(sameDayExact.getMinutes()).toBe(0);

    // Same day, earlier time (Monday 01:00) -> next Monday (Dec 14)
    const sameDayEarlier = computeNextWeeklyRun(1, 1, 0, mondayMorning);
    expect(sameDayEarlier.getDate()).toBe(14);
    expect(sameDayEarlier.getHours()).toBe(1);

    // Later in the same week (Thursday = 4, 04:15) -> Dec 10
    const laterInWeek = computeNextWeeklyRun(4, 4, 15, mondayMorning);
    expect(laterInWeek.getDay()).toBe(4);
    expect(laterInWeek.getDate()).toBe(10);
    expect(laterInWeek.getHours()).toBe(4);
    expect(laterInWeek.getMinutes()).toBe(15);

    // Across week boundary: Friday 2026-12-11 18:00 -> Monday (1) 03:00 => Dec 14
    const fridayEvening = new Date(2026, 11, 11, 18, 0, 0, 0);
    const nextMonday = computeNextWeeklyRun(1, 3, 0, fridayEvening);
    expect(nextMonday.getDay()).toBe(1);
    expect(nextMonday.getDate()).toBe(14);
    expect(nextMonday.getHours()).toBe(3);
    expect(nextMonday.getMinutes()).toBe(0);

    // Across week boundary: Saturday 2026-12-12 23:30 -> Sunday (0) 01:00 => Dec 13
    const saturdayNight = new Date(2026, 11, 12, 23, 30, 0, 0);
    const nextSunday = computeNextWeeklyRun(0, 1, 0, saturdayNight);
    expect(nextSunday.getDay()).toBe(0);
    expect(nextSunday.getDate()).toBe(13);
    expect(nextSunday.getHours()).toBe(1);
    expect(nextSunday.getMinutes()).toBe(0);
  });
});
