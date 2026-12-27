import React from "react";

const views = {
  "风险研判": ["风险列表", "攻击记录"],
  "业务系统": ["业务列表", "业务拓扑"],
  "API 资产": ["接口清单", "敏感数据治理"],
  "主机设备": ["主机列表", "网络流量"],
};

export function AssetViews({section, secondary, onChange}: {
  section: keyof typeof views;
  secondary: boolean;
  onChange: (secondary: boolean) => void;
}) {
  return <div role="group" aria-label={section+"视图"} className="flex w-fit shrink-0 gap-1 rounded-lg bg-slate-100 p-1 text-sm dark:bg-slate-900">
    {views[section].map((label, i) => <button key={label} type="button" aria-pressed={secondary === (i === 1)}
      onClick={() => { if (secondary !== (i === 1)) onChange(i === 1); }}
      className="rounded-md px-3 py-2 font-medium text-slate-600 hover:text-cyan-700 aria-pressed:bg-white aria-pressed:text-cyan-700 aria-pressed:shadow-sm dark:text-slate-400 dark:aria-pressed:bg-slate-800 dark:aria-pressed:text-cyan-300">
      {label}
    </button>)}
  </div>;
}
