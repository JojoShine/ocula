import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  AgentBinaryError,
  buildSanitizedAuditDetail,
  getSshAgentService,
  listAgentPackages,
  normalizeRemotePlatform,
  readAgentBinary,
  renderInstallScript,
  renderSystemdUnit,
  resolveAgentBinaryPath,
  sanitizeSecretFromText,
  validateSshDeployParams,
  validateSshUninstallParams,
} from "../agent-deploy";
import { AgentModeSchema } from "../protocol";

describe("AgentModeSchema", () => {
  it("supports traffic capture, replay, and read-only logs", () => {
    expect(AgentModeSchema.parse("sniff")).toBe("sniff");
    expect(AgentModeSchema.parse("proxy")).toBe("proxy");
    expect(AgentModeSchema.parse("mirror")).toBe("mirror");
    expect(AgentModeSchema.parse("replay")).toBe("replay");
    expect(AgentModeSchema.parse("logs")).toBe("logs");
    expect(() => AgentModeSchema.parse("invalid")).toThrow();
  });
});

describe("SSH collection services", () => {
  it("installs log collection with independent state and read-only system access", () => {
    const service = getSshAgentService("logs");
    expect(service.name).toBe("ocula-agent-logs");
    const unit = renderSystemdUnit("logs", service);
    expect(unit).toContain("ProtectSystem=strict");
    expect(unit).toContain("StateDirectory=ocula-agent-logs");
    expect(unit).not.toContain("CAP_NET_RAW");
    expect(unit).not.toContain("CAP_NET_ADMIN");
  });

  it("keeps the legacy sniff service and installs proxy and mirror independently", () => {
    const sniff = getSshAgentService("sniff");
    const proxy = getSshAgentService("proxy");
    const mirror = getSshAgentService("mirror");

    expect(sniff).toEqual({ name: "ocula-agent", binary: "/usr/local/bin/ocula-agent", config: "/etc/ocula/agent.json" });
    expect(proxy).toEqual({ name: "ocula-agent-proxy", binary: "/usr/local/bin/ocula-agent-proxy", config: "/etc/ocula/agent-proxy.json" });
    expect(mirror.name).toBe("ocula-agent-mirror");
    expect(renderSystemdUnit("proxy", proxy)).toContain(`ExecStart=${proxy.binary} --config ${proxy.config}`);
    expect(renderSystemdUnit("sniff", sniff)).toContain("AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN");
    expect(renderSystemdUnit("proxy", proxy)).not.toContain("CAP_NET_RAW");
    const script = renderInstallScript({
      mode: "proxy", serverUrl: "https://console.example.test", token: "token_example", target: "http://127.0.0.1:8080",
    });
    expect(script).toContain("systemctl enable --now ocula-agent-proxy\n");
    expect(script).not.toContain("systemctl restart ocula-agent\n");
    expect(validateSshUninstallParams({ host: "example.test", password: "fixture", mode: "proxy" })).toMatchObject({
      success: true, data: { mode: "proxy" },
    });
  });
});

describe("resolveAgentBinaryPath & readAgentBinary", () => {
  const tempDirs: string[] = [];
  const originalDistDirEnv = process.env.OCULA_AGENT_DIST_DIR;

  afterEach(async () => {
    if (originalDistDirEnv === undefined) {
      delete process.env.OCULA_AGENT_DIST_DIR;
    } else {
      process.env.OCULA_AGENT_DIST_DIR = originalDistDirEnv;
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        await fs.rm(dir, { recursive: true, force: true });
      }
    }
  });

  it("resolves whitelisted os/arch pairs safely", () => {
    const res = resolveAgentBinaryPath("linux", "amd64", "/tmp/ocula-dist");
    expect(res.filename).toBe("ocula-agent-linux-amd64");
    expect(res.filePath).toBe(path.resolve("/tmp/ocula-dist", "ocula-agent-linux-amd64"));
  });

  it("blocks path traversal and unsupported platforms", () => {
    const badInputs: Array<[string, string]> = [
      ["../etc", "amd64"],
      ["linux", "../passwd"],
      ["linux/..", "amd64"],
      ["windows", "amd64"],
      ["linux", "386"],
      ["linux\0", "amd64"],
      ["", "arm64"],
    ];

    for (const [targetOs, targetArch] of badInputs) {
      expect(() => resolveAgentBinaryPath(targetOs, targetArch)).toThrow(
        AgentBinaryError
      );
    }
  });

  it("reads binary and computes accurate SHA-256 digest", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-dist-test-"));
    tempDirs.push(tmpDir);
    const payload = Buffer.from("ocula-static-binary-mock-content", "utf8");
    await fs.writeFile(path.join(tmpDir, "ocula-agent-linux-arm64"), payload);

    const loaded = await readAgentBinary("linux", "arm64", tmpDir);
    const expectedHash = crypto.createHash("sha256").update(payload).digest("hex");
    expect(loaded.size).toBe(payload.length);
    expect(loaded.sha256).toBe(expectedHash);
  });

  it("throws 404 AgentBinaryError when binary is missing", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-dist-empty-"));
    tempDirs.push(tmpDir);

    await expect(readAgentBinary("linux", "amd64", tmpDir)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });
  });

  it("uses OCULA_AGENT_DIST_DIR env var when baseDir is omitted", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-env-dist-"));
    tempDirs.push(tmpDir);
    process.env.OCULA_AGENT_DIST_DIR = `  ${tmpDir}  `;

    const resolved = resolveAgentBinaryPath("linux", "amd64");
    expect(resolved.distRoot).toBe(path.resolve(tmpDir));
    expect(resolved.filePath).toBe(path.resolve(tmpDir, "ocula-agent-linux-amd64"));
  });

  it("lists all 4 platforms with checksums.sha256 parsing, fallback SHA-256, and file sizes", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-pkg-list-"));
    tempDirs.push(tmpDir);

    const linuxAmd64Payload = Buffer.from("linux-amd64-binary-payload", "utf8");
    const darwinArm64Payload = Buffer.from("darwin-arm64-binary-payload-longer", "utf8");
    const expectedDarwinHash = crypto
      .createHash("sha256")
      .update(darwinArm64Payload)
      .digest("hex");
    const checksumFileHash = "a".repeat(64);

    await fs.writeFile(path.join(tmpDir, "ocula-agent-linux-amd64"), linuxAmd64Payload);
    await fs.writeFile(path.join(tmpDir, "ocula-agent-darwin-arm64"), darwinArm64Payload);
    await fs.writeFile(
      path.join(tmpDir, "checksums.sha256"),
      `${checksumFileHash}  ocula-agent-linux-amd64\n`,
      "utf8"
    );

    process.env.OCULA_AGENT_DIST_DIR = tmpDir;
    const result = await listAgentPackages();

    expect(result.distRoot).toBe(path.resolve(tmpDir));
    expect(result.packages.map((p) => `${p.os}/${p.arch}`)).toEqual([
      "linux/amd64",
      "linux/arm64",
      "darwin/arm64",
      "darwin/amd64",
    ]);

    const linuxAmd64 = result.packages[0];
    expect(linuxAmd64).toMatchObject({
      os: "linux",
      arch: "amd64",
      filename: "ocula-agent-linux-amd64",
      available: true,
      sizeBytes: linuxAmd64Payload.length,
      sha256: checksumFileHash,
      downloadPath: "/api/v1/agents/download/linux/amd64",
    });
    expect(linuxAmd64.updatedAt).toBeTruthy();

    const linuxArm64 = result.packages[1];
    expect(linuxArm64).toMatchObject({
      os: "linux",
      arch: "arm64",
      available: false,
      sizeBytes: null,
      sha256: null,
      updatedAt: null,
      downloadPath: "/api/v1/agents/download/linux/arm64",
    });

    const darwinArm64 = result.packages[2];
    expect(darwinArm64).toMatchObject({
      os: "darwin",
      arch: "arm64",
      available: true,
      sizeBytes: darwinArm64Payload.length,
      sha256: expectedDarwinHash,
      downloadPath: "/api/v1/agents/download/darwin/arm64",
    });
  });
});

describe("renderInstallScript", () => {
  it("generates sniff install script with CAP_NET_RAW, 0600 config, and no-Nginx notice", () => {
    const script = renderInstallScript({
      serverUrl: "http://10.0.1.10:3000/",
      token: "ocula_agt_abcdef1234567890",
      mode: "sniff",
      iface: "lo",
      ports: "auto",
    });

    expect(script).toContain("#!/usr/bin/env bash");
    expect(script).toContain("chmod 0600 /etc/ocula/agent.json");
    expect(script).toContain("AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN");
    expect(script).toContain("无需修改任何 Nginx 配置");
    expect(script).toContain('"mode": "sniff"');
    expect(script).toContain('"iface": "lo"');
    expect(script).toContain('"ports": "auto"');
    expect(script).toContain("http://10.0.1.10:3000/api/v1/agents/download/");
  });

  it("rejects shell injection payloads across parameters", () => {
    expect(() =>
      renderInstallScript({
        serverUrl: "http://10.0.1.10:3000;rm -rf /",
        token: "ocula_agt_abcdef1234567890",
      })
    ).toThrow();

    expect(() =>
      renderInstallScript({
        serverUrl: "http://10.0.1.10:3000",
        token: "ocula_agt_$(whoami)",
      })
    ).toThrow();

    expect(() =>
      renderInstallScript({
        serverUrl: "http://10.0.1.10:3000",
        token: "ocula_agt_abcdef1234567890",
        iface: "lo;id",
      })
    ).toThrow();

    expect(() =>
      renderInstallScript({
        serverUrl: "http://10.0.1.10:3000",
        token: "ocula_agt_abcdef1234567890",
        ports: "80,`id`",
      })
    ).toThrow();

    expect(() =>
      renderInstallScript({
        serverUrl: "http://10.0.1.10:3000",
        token: "ocula_agt_abcdef1234567890",
        ports: "99999",
      })
    ).toThrow();
  });
});

describe("SSH deploy validation & zero credential leakage", () => {
  it("validates SSH deploy params and rejects injection or missing credentials", () => {
    const okPassword = validateSshDeployParams({
      host: "10.0.1.25",
      port: 22,
      username: "root",
      authType: "password",
      password: "super-secret-password",
      serverUrl: "http://10.0.1.10:3000",
      token: "ocula_agt_abcdef1234567890",
      mode: "sniff",
      iface: "lo",
      ports: "8080,8443",
    });
    expect(okPassword.success).toBe(true);

    const missingPassword = validateSshDeployParams({
      host: "10.0.1.25",
      port: 22,
      username: "root",
      authType: "password",
      serverUrl: "http://10.0.1.10:3000",
      token: "ocula_agt_abcdef1234567890",
    });
    expect(missingPassword.success).toBe(false);

    const injectedHost = validateSshDeployParams({
      host: "10.0.1.25;cat /etc/shadow",
      port: 22,
      username: "root",
      authType: "password",
      password: "secret",
      serverUrl: "http://10.0.1.10:3000",
      token: "ocula_agt_abcdef1234567890",
    });
    expect(injectedHost.success).toBe(false);

    const uninstallInvalidKey = validateSshUninstallParams({
      host: "10.0.1.25",
      port: 22,
      username: "root",
      authType: "privateKey",
      privateKey: "   ",
    });
    expect(uninstallInvalidKey.success).toBe(false);
  });

  it("never includes credentials in sanitized audit detail or redacted errors", () => {
    const detail = buildSanitizedAuditDetail({
      host: "10.0.1.25",
      port: 22,
      username: "root",
      authType: "password",
      mode: "sniff",
      agentId: "agt_123",
      agentName: "prod-sniff",
      ok: true,
    });

    const keys = Object.keys(detail);
    expect(keys).not.toContain("password");
    expect(keys).not.toContain("privateKey");
    expect(keys).not.toContain("passphrase");
    expect(keys).not.toContain("token");
    expect(detail).toMatchObject({
      host: "10.0.1.25",
      port: 22,
      username: "root",
      mode: "sniff",
      agentId: "agt_123",
    });

    const secretPw = "MyUltraSecret!2026";
    const secretPem =
      "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----";
    const redacted = sanitizeSecretFromText(
      `Auth failed for ${secretPw} using ${secretPem}`,
      [secretPw, secretPem]
    );
    expect(redacted).not.toContain(secretPw);
    expect(redacted).not.toContain("abcdef123456");
    expect(redacted).toContain("[REDACTED]");
  });

  it("normalizes remote uname platforms accurately", () => {
    expect(normalizeRemotePlatform("Linux\n", "x86_64\n")).toEqual({
      os: "linux",
      arch: "amd64",
    });
    expect(normalizeRemotePlatform("Linux", "aarch64")).toEqual({
      os: "linux",
      arch: "arm64",
    });
    expect(normalizeRemotePlatform("Darwin", "arm64")).toEqual({
      os: "darwin",
      arch: "arm64",
    });
    expect(() => normalizeRemotePlatform("FreeBSD", "x86_64")).toThrow();
  });
});
