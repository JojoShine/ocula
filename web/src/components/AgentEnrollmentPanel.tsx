"use client";

import { useEffect, useState, type FormEvent } from "react";
import { apiFetch } from "@/lib/ui-types";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";

const endpoint = "/api/v1/agents/enrollment";
const platforms: { value: Platform; label: string }[] = [
  { value: "windows", label: "Windows x64" },
  { value: "linux", label: "Linux" },
  { value: "darwin", label: "macOS" },
];
const modes = {
  windows: ["unified"], linux: ["unified", "logs", "sniff", "proxy", "mirror"], darwin: ["proxy", "mirror", "logs"],
};
type Platform = keyof typeof modes;
type Settings = {
  server: string; profile?: string; fingerprint?: string; current: number; total: number;
  dates: { type: string; expires: string }[];
};
type Issued = { code: string; digest: string; server: string; expires: number };
const link = "font-medium text-cyan-700 hover:underline dark:text-cyan-300";

function download(text: string, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

export function AgentEnrollmentPanel() {
  const [settings, setSettings] = useState<Settings>();
  const [issued, setIssued] = useState<Issued>();
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<Platform>("windows");
  const [mode, setMode] = useState("unified");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    if (location.protocol !== "https:") {
      setNotice("请通过 HTTPS 访问控制台后签发安装码。");
      return;
    }
    apiFetch<Settings>(endpoint, { signal: controller.signal }).then(setSettings).catch(err => {
      if (!controller.signal.aborted) setNotice(String(err));
    });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!issued) return;
    const timer = setTimeout(() => { setIssued(undefined); setNotice("安装码已过期。"); }, issued.expires - Date.now());
    return () => clearTimeout(timer);
  }, [issued]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !settings) return;
    setBusy(true);
    setNotice("");
    try {
      if (issued) {
        await apiFetch(endpoint + "?digest=" + issued.digest, { method: "DELETE" });
        setIssued(undefined);
        setNotice("已撤销未使用的安装码，已注册的节点不受影响。");
      } else {
        setIssued(await apiFetch<Issued>(endpoint, { method: "POST", body: JSON.stringify({ name, platform, mode }) }));
      }
    } catch (err) {
      setNotice(String(err));
    } finally {
      setBusy(false);
    }
  }

  return <form onSubmit={submit} className="min-w-0 space-y-3 text-xs leading-5 text-slate-600 dark:text-slate-300">
    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">一次性安装码</h3>
    <p>每台新主机使用一个安装码，15 分钟内有效。请通过可信渠道交付，安装后删除文件。</p>
    {settings && <div className="space-y-1 rounded-lg bg-slate-50 p-3 dark:bg-slate-800">
      <p className="break-all">{issued?.server ?? settings.server}</p>
      {settings.profile ? <>
        <p className="break-all">证书包 SHA-256 · {settings.fingerprint}</p>
        <p>已确认当前证书包的托管探针 {settings.current} / {settings.total}，不含旧版和系统信任节点。</p>
        <button className={link} type="button" onClick={() => download(settings.profile!, "trust.ocula")}>下载旧节点信任文件（不含安装码）</button>
      </> : <p>使用操作系统信任的 HTTPS 证书</p>}
      {settings.dates.map(({type, expires}, i) => {
        const left = Date.parse(expires) - Date.now();
        const warn = left < (type === "CA" ? 430 : 30) * 86400000;
        return <p key={i} className={warn ? "font-medium text-amber-600 dark:text-amber-300" : ""}>
          {type} · {new Date(expires).toLocaleDateString()} {left <= 0 ? "已到期" : warn ? "到期，请安排续签或轮换" : "到期"}
        </p>;
      })}
    </div>}
    <label className="block">Agent 名称
      <Input required maxLength={120} disabled={!!issued || busy} value={name} onChange={e => setName(e.target.value)} placeholder="如 gateway-01" />
    </label>
    <div className="grid gap-3 sm:grid-cols-2">
      <div>操作系统<Select<Platform> ariaLabel="操作系统" disabled={!!issued || busy} value={platform}
        options={platforms} onChange={p => { setPlatform(p); setMode(modes[p][0]); }} /></div>
      <div>采集模式<Select ariaLabel="安装码采集模式" disabled={!!issued || busy || platform === "windows"} value={mode}
        options={modes[platform].map(value => ({value, label: value}))} onChange={setMode} /></div>
    </div>
    {issued && <>
      <p>有效至 {new Date(issued.expires).toLocaleTimeString()}，仅可兑换一次。</p>
      <div className="flex flex-wrap gap-3">
        <button type="button" className={link} onClick={async () => {
          try { await navigator.clipboard.writeText(issued.code); setNotice("已复制安装码。"); }
          catch { setNotice("无法访问剪贴板，请下载安装码文件。"); }
        }}>复制安装码</button>
        <button type="button" className={link} onClick={() => download(issued.code, "agent.ocula")}>下载 agent.ocula</button>
      </div>
      {platform === "windows" ? <p>双击通用 EXE，粘贴安装码或填写安装码文件的绝对路径，地址与证书留空。安装器将验证首次心跳。</p> :
        <><p>从「安装包下载」获取对应架构的程序，核对后重命名为 ocula-agent。以下命令注册、验证心跳并前台启动，重启时只需最后一行。</p>
          <pre className="overflow-auto rounded-lg bg-slate-900 p-3 text-slate-100">{`chmod 700 ./ocula-agent && chmod 600 agent.ocula &&
./ocula-agent --enroll-file agent.ocula --config agent.json${mode === "proxy" || mode === "mirror" ? " --listen 127.0.0.1:18080" : ""} &&
./ocula-agent --config agent.json`}</pre></>}
    </>}
    <button type="submit" disabled={busy || !settings || !name.trim()} className="rounded-lg bg-cyan-700 px-3 py-2 font-medium text-white hover:bg-cyan-600 disabled:opacity-50">
      {issued ? "撤销未使用的安装码" : "生成一次性安装码"}
    </button>
    {notice && <p role="status">{notice}</p>}
  </form>;
}
