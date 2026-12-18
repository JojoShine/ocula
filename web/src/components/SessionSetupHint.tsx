export function SessionSetupHint({settings,onConfigure}:{
  settings:{enabled:boolean;flowDNS:boolean;flowProcess:boolean};
  onConfigure:()=>void;
}) {
  const missing=[
    !settings.enabled && "网络会话采集",
    !settings.flowDNS && "DNS 域名关联",
    !settings.flowProcess && "进程名称关联",
  ].filter(Boolean);
  if (!missing.length) return null;
  return <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-cyan-50 px-4 py-3 text-xs leading-5 text-cyan-900 dark:bg-cyan-950/40 dark:text-cyan-200">
    <span>{missing.join("、")}未开启，可在平台按需授权。</span>
    <button className="rounded-lg border border-cyan-600/40 px-3 py-2 hover:border-cyan-600" onClick={onConfigure}>前往采集设置</button>
  </div>;
}
