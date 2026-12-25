import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { EventEmitter as NodeEmitter } from "node:events";
import type { Writable as NodeWritable } from "node:stream";
import { expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { sshDeployAgent, sshUninstallAgent, sshUpgradeAgent } from "../agent-deploy";

const transport = vi.hoisted(() => ({ commands: [] as string[], uploadNumber: 0, upgradeCode: 0, execStartOutput: "" }));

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
          : command.includes("systemctl show -p ExecStart") ? transport.execStartOutput
          : command.includes("mktemp -d") ? `/tmp/ocula-agent.${String(++transport.uploadNumber).padStart(10, "0")}`
          : command.startsWith("systemctl is-active") ? "active"
          : command === "id -u" ? "0" : "";
        queueMicrotask(() => {
          channel.emit("data", Buffer.from(output));
          channel.emit("close", command.includes("ocula-backup") ? transport.upgradeCode : 0);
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

it("uses isolated Linux paths for unified SSH install and uninstall",async()=>{
  const distDir=await fs.mkdtemp(path.join(os.tmpdir(),"ocula-unified-"));
  const ssh={host:"linux.example.test",password:"fixture-only",mode:"unified" as const};
  try {
    await fs.writeFile(path.join(distDir,"ocula-agent-linux-amd64"),"fixture-agent-binary");
    transport.commands.length=0;
    const result=await sshDeployAgent({...ssh,distDir,serverUrl:"https://console.example.test",token:"fixture_token"});
    expect(result.ok).toBe(true);
    expect(transport.commands.join("\n")).toContain("test ! -e /etc/ocula/agent-unified.json");
    expect(transport.commands.join("\n")).toContain("systemctl enable --now ocula-agent-unified");
    expect((await sshUninstallAgent(ssh)).ok).toBe(true);
    const cmds=transport.commands.join("\n");
    expect(cmds).toContain("systemctl disable --now ocula-agent-unified;");
    expect(cmds).not.toContain("ocula-agent-logs");
    expect(cmds).not.toContain("/etc/ocula/agent.json");
  } finally {
    await fs.rm(distDir,{recursive:true,force:true});
  }
});

it("checks release and checksum before upgrading only the selected service with rollback",async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),"ocula-upgrade-"));
  vi.stubEnv("OCULA_AGENT_DIST_DIR",dir);
  const payload=Buffer.from("fixture");
  const name="ocula-agent-linux-amd64";
  const hash=createHash("sha256").update(payload).digest("hex");
  const request={host:"host.test",password:"fixture-only",agentId:"one",release:"0.2.10"};
  const node={mode:"proxy",version:"0.2.9",tokenHash:"a".repeat(64)};
  try {
    await fs.writeFile(path.join(dir,"version.txt"),request.release);
    await fs.writeFile(path.join(dir,name),payload);
    transport.commands.length=0;
    expect((await sshUpgradeAgent(request,{...node,version:"1.0.0"})).ok).toBe(false);
    expect(transport.commands).toHaveLength(0);
    expect((await sshUpgradeAgent(request,node)).ok).toBe(false);
    expect(transport.commands.join(" ")).not.toContain("systemctl restart");
    await fs.writeFile(path.join(dir,"checksums.sha256"),hash+"  "+name+"\n");
    expect((await sshUpgradeAgent(request,node)).ok).toBe(true);
    const command=transport.commands.join("\n");
    expect(command).toContain("ocula-backup");
    expect(command).toContain("systemctl restart ocula-agent-proxy");
    expect(command).not.toContain("/etc/ocula/agent.json");
    expect(command).toContain(hash);
    transport.upgradeCode=1;
    expect((await sshUpgradeAgent(request,node)).ok).toBe(false);
  } finally {
    transport.upgradeCode=0;
    vi.unstubAllEnvs();
    await fs.rm(dir,{recursive:true,force:true});
  }
});

it("detects custom systemd ExecStart binary/config path and preserves ownership, mode, and capabilities", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "ocula-custom-upgrade-"));
  vi.stubEnv("OCULA_AGENT_DIST_DIR", dir);
  const payload = Buffer.from("fixture-unified-v2");
  const name = "ocula-agent-linux-amd64";
  const hash = createHash("sha256").update(payload).digest("hex");
  const request = { host: "20.88.134.141", password: "fixture-only", agentId: "custom-141", release: "0.5.20" };
  const node = { mode: "unified", version: "0.5.16", tokenHash: "b".repeat(64) };
  try {
    await fs.writeFile(path.join(dir, "version.txt"), request.release);
    await fs.writeFile(path.join(dir, name), payload);
    await fs.writeFile(path.join(dir, "checksums.sha256"), `${hash}  ${name}\n`);
    transport.commands.length = 0;
    transport.execStartOutput =
      "ExecStart={ path=/opt/ocula-haian-log/unified/ocula-agent ; argv[]=/opt/ocula-haian-log/unified/ocula-agent --config /opt/ocula-haian-log/unified/agent.json ; ignore_errors=no ; }";
    const res = await sshUpgradeAgent(request, node);
    expect(res.ok).toBe(true);
    const joined = transport.commands.join("\n");
    expect(joined).toContain("systemctl show -p ExecStart ocula-agent-unified");
    expect(joined).not.toContain("--value");
    expect(joined).toContain("test -f /opt/ocula-haian-log/unified/agent.json");
    expect(joined).toContain("test -x /opt/ocula-haian-log/unified/ocula-agent");
    expect(joined).toContain("chown --reference=/opt/ocula-haian-log/unified/ocula-agent");
    expect(joined).toContain("chmod --reference=/opt/ocula-haian-log/unified/ocula-agent");
    expect(joined).toContain("getcap");
    expect(joined).toContain("setcap");
    expect(joined).toContain("systemctl restart ocula-agent-unified");
    expect(joined).not.toContain("/usr/local/bin/ocula-agent-unified");
    expect(joined).not.toContain("/etc/ocula/agent-unified.json");
  } finally {
    transport.execStartOutput = "";
    vi.unstubAllEnvs();
    await fs.rm(dir, { recursive: true, force: true });
  }
});
