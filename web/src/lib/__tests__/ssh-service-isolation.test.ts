import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { EventEmitter as NodeEmitter } from "node:events";
import type { Writable as NodeWritable } from "node:stream";
import { expect, it, vi } from "vitest";
import { sshDeployAgent, sshUninstallAgent } from "../agent-deploy";

const transport = vi.hoisted(() => ({ commands: [] as string[], uploadNumber: 0 }));

vi.mock("ssh2", async () => {
  const { EventEmitter } = await import("node:events");
  const { Writable } = await import("node:stream");

  return {
    Client: class extends EventEmitter {
      connect() {
        queueMicrotask(() => this.emit("ready"));
      }

      exec(command: string, callback: (error: null, channel: NodeEmitter & { stderr: NodeEmitter }) => void) {
        transport.commands.push(command);
        const channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
        callback(null, channel);
        const output = command.includes("uname -s") ? "Linux|x86_64|0"
          : command.includes("mktemp -d") ? `/tmp/ocula-agent.${String(++transport.uploadNumber).padStart(10, "0")}`
          : command.startsWith("systemctl is-active") ? "active"
          : command === "id -u" ? "0" : "";
        queueMicrotask(() => {
          channel.emit("data", Buffer.from(output));
          channel.emit("close", 0);
        });
      }

      sftp(callback: (error: null, sftp: { createWriteStream: () => NodeWritable }) => void) {
        callback(null, { createWriteStream: () => new Writable({ write(_chunk, _encoding, done) { done(); } }) });
      }

      end() {}
    },
  };
});

it("deploys both modes on the same Linux target and removes only the proxy on request", async () => {
  const distDir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-ssh-test-"));
  try {
    await fs.writeFile(path.join(distDir, "ocula-agent-linux-amd64"), "fixture-agent-binary");
    const ssh = { host: "linux.example.test", password: "fixture-only" };
    const deploy = { ...ssh, serverUrl: "https://console.example.test", token: "token_fixture", distDir };
    expect((await sshDeployAgent({ ...deploy, mode: "sniff" })).ok).toBe(true);
    expect((await sshDeployAgent({ ...deploy, mode: "proxy", target: "http://127.0.0.1:8080" })).ok).toBe(true);
    const install = transport.commands.join("\n");
    expect(install).toContain("/etc/ocula/agent.json");
    expect(install).toContain("/etc/ocula/agent-proxy.json");
    expect(install).toContain("systemctl enable --now ocula-agent &&");
    expect(install).toContain("systemctl enable --now ocula-agent-proxy &&");

    transport.commands.length = 0;
    expect((await sshUninstallAgent({ ...ssh, mode: "proxy" })).ok).toBe(true);
    const uninstall = transport.commands.join("\n");
    expect(uninstall).toContain("systemctl disable --now ocula-agent-proxy;");
    expect(uninstall).toContain("/etc/ocula/agent-proxy.json");
    expect(uninstall).not.toContain("/etc/ocula/agent.json");
    expect(uninstall).not.toContain("systemctl disable --now ocula-agent;");
  } finally {
    await fs.rm(distDir, { recursive: true, force: true });
  }
});
