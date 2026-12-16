"use client";

import React, { useEffect, useState } from "react";
import {
  Activity, Inbox, Users, SlidersHorizontal,
  ListTree,
  BellRing,
  Boxes,
  ChartNoAxesCombined,
  ChartSpline,
  Layers,
  LogOut,
  Moon,
  Network,
  Workflow,
  Radio,
  HeartPulse,
  ScanSearch,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  Sun,
  User,
} from "lucide-react";
import { OculaLogo } from "@/components/ui/OculaLogo";
import { roleLabel } from "@/lib/incident-workflow";
import type { NavTabId, ThemeMode } from "@/lib/ui-types";

export const THEME_STORAGE_KEY = "ocula-theme";

interface NavItemConfig {
  id: NavTabId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItemConfig[] = [
  {
    id: "health",
    label: "业务总览",
    subtitle: "按业务查看请求、错误率、可用性和待处置风险",
    icon: HeartPulse,
  },
  {
    id: "incidents",
    label: "事件中心",
    subtitle: "按业务关联 API、主机和服务异常，查看影响与事件时间线",
    icon: ListTree,
  },
  {id:"inbox",label:"我的通知",subtitle:"分派、协作、超时提醒与恢复验证",icon:Inbox},
  {
    id: "overview",
    label: "态势总览",
    subtitle: "全局风险指标、P0 优先事实与敏感数据暴露趋势",
    icon: Activity,
  },
  {
    id: "alerts",
    label: "告警中心",
    subtitle: "主机、服务、SNMP 与 API 风险的统一跟踪和处置",
    icon: BellRing,
  },
  {
    id: "businesses",
    label: "业务系统",
    subtitle: "管理业务归属、API 匹配规则、主机和服务依赖",
    icon: Boxes,
  },
  {
    id: "topology",
    label: "业务拓扑",
    subtitle: "查看 API 归属、业务系统和共享资源的关系",
    icon: Workflow,
  },
  {
    id: "graph",
    label: "知识图谱",
    subtitle: "五层 API 资产—敏感字段—风险事实—规则交互溯源图谱",
    icon: Network,
  },
  {
    id: "assets",
    label: "资产台账",
    subtitle: "API 服务资产归属、影子接口治理与鉴权暴露面盘点",
    icon: Layers,
  },
  {
    id: "facts",
    label: "风险事实",
    subtitle: "已验证的风险事实工单、脱敏证据回溯与处置流转",
    icon: ShieldAlert,
  },
  {
    id: "behavior",
    label: "API 行为异常分析",
    subtitle: "接口访问基线、来源分布与高敏数据读取趋势",
    icon: ChartNoAxesCombined,
  },
  {id:"agents",label:"Agent 管理",subtitle:"节点状态、采集健康、安装包与版本升级",icon:Radio},
  {
    id: "devices",
    label: "设备管理",
    subtitle: "查看主机运行指标，管理 SSH 设备与探针",
    icon: ServerCog,
  },
  {
    id: "monitors",
    label: "服务与 SNMP",
    subtitle: "服务可用性、响应耗时和网络设备只读监控",
    icon: HeartPulse,
  },
  {
    id: "network",
    label: "网络流量分析",
    subtitle: "对照整机收发带宽、API 请求与 HTTP 错误",
    icon: ChartSpline,
  },
  {
    id: "attack-events",
    label: "攻击事件",
    subtitle: "查看攻击尝试、拦截与已证实影响",
    icon: ShieldCheck,
  },
  {
    id: "scans",
    label: "主动自查",
    subtitle: "白名单资产受控主动自查、每周定时体检与整改清单导出",
    icon: ScanSearch,
  },
  {
    id: "collectors",
    label: "采集与规则",
    subtitle: "日志源、HAR 离线导入、检测规则与白名单管理",
    icon: SlidersHorizontal,
  },
  {id:"members",label:"协作成员",subtitle:"管理事件处置角色和可访问的业务",icon:Users},
];

export interface AppShellProps {
  activeTab: NavTabId;
  onTabChange: (tab: NavTabId) => void;
  username: string;
  role?:string;
  onLogout: () => void | Promise<void>;
  badges?: Partial<Record<NavTabId, number>>;
  children: React.ReactNode;
}

export function AppShell({
  activeTab,
  onTabChange,
  username, role,
  onLogout,
  badges,
  children,
}: AppShellProps) {
  const [theme, setTheme] = useState<ThemeMode>("dark");
  const [loggingOut, setLoggingOut] = useState(false);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") {
        setTheme(saved);
        document.documentElement.classList.toggle("dark", saved === "dark");
      } else {
        document.documentElement.classList.toggle("dark", true);
      }
    } catch {
      document.documentElement.classList.toggle("dark", true);
    }
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await onLogout();
    } finally {
      setLoggingOut(false);
    }
  };

  const items=role?NAV_ITEMS.filter(i=>i.id==="incidents" || i.id==="inbox"):NAV_ITEMS;
  const currentNav =
    NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];
  const isWorkbenchTab =
    activeTab === "graph" || activeTab === "assets" || activeTab === "facts";

  return (
    <div className="flex h-screen w-full overflow-hidden bg-slate-50 text-slate-900 transition-colors duration-150 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden h-screen w-64 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        {/* Brand Header */}
        <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-slate-200 px-4 dark:border-slate-800">
          <OculaLogo size={38} showWordmark subtitle="API 风险事实知识图谱" className="min-w-0" />
          <span className="shrink-0 rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/70 dark:text-cyan-300">
            V1
          </span>
        </div>

        {/* Navigation Links */}
        <nav className="min-h-0 flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="主导航">
          <div className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
            安全控制台
          </div>
          {items.map((item) => {
            const Icon = item.icon;
            const isActive = item.id === activeTab;
            const badgeCount = badges?.[item.id];
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onTabChange(item.id)}
                className={`group flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm font-medium transition-colors ${
                  isActive
                    ? "border border-cyan-300 border-l-2 border-l-cyan-500 bg-cyan-50 text-cyan-800 dark:border-cyan-800/80 dark:border-l-cyan-500 dark:bg-cyan-950/60 dark:text-cyan-300"
                    : "border border-transparent text-slate-700 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/80 dark:hover:text-slate-100"
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive
                        ? "text-cyan-600 dark:text-cyan-400"
                        : "text-slate-400 group-hover:text-slate-600 dark:text-slate-500 dark:group-hover:text-slate-300"
                    }`}
                  />
                  <span>{item.label}</span>
                </span>
                {typeof badgeCount === "number" && badgeCount > 0 && (
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-semibold tabular-nums ${
                      isActive
                        ? "bg-cyan-600 text-white dark:bg-cyan-600 dark:text-white"
                        : "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                    }`}
                  >
                    {badgeCount > 99 ? "99+" : badgeCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Bottom Admin & Theme Controls */}
        <div className="shrink-0 border-t border-slate-200 p-3 dark:border-slate-800">
          <div className="mb-2 flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 dark:border-slate-800 dark:bg-slate-950/70">
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                <User className="h-3.5 w-3.5" />
              </div>
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {username}
                </div>
                <div className="text-[10px] text-slate-500 dark:text-slate-400">
                  {roleLabel(role??"admin")}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={toggleTheme}
              title={theme === "dark" ? "切换至亮色模式" : "切换至深色模式"}
              aria-label={theme === "dark" ? "切换至亮色模式" : "切换至深色模式"}
              className="rounded-md border border-slate-200 bg-white p-1.5 text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {theme === "dark" ? (
                <Sun className="h-3.5 w-3.5 text-amber-400" />
              ) : (
                <Moon className="h-3.5 w-3.5 text-slate-700" />
              )}
            </button>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            disabled={loggingOut}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 disabled:opacity-60 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-rose-800 dark:hover:bg-rose-950/60 dark:hover:text-rose-300"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>{loggingOut ? "正在退出..." : "退出登录"}</span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex h-screen min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Bar */}
        <header className="relative z-20 h-16 shrink-0 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
          <div className="flex h-full w-full items-center justify-between gap-4 px-5">
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex shrink-0 items-center lg:hidden">
                <OculaLogo size={32} />
              </div>
              <div className="min-w-0">
                <h1 className="truncate text-base font-semibold text-slate-900 dark:text-slate-100">
                  {currentNav.label}
                </h1>
                <p className="hidden truncate text-xs text-slate-500 sm:block dark:text-slate-400">
                  {currentNav.subtitle}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={toggleTheme}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                {theme === "dark" ? (
                  <>
                    <Sun className="h-3.5 w-3.5 text-amber-400" />
                    <span className="hidden sm:inline">亮色</span>
                  </>
                ) : (
                  <>
                    <Moon className="h-3.5 w-3.5 text-slate-600" />
                    <span className="hidden sm:inline">深色</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleLogout}
                disabled={loggingOut}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 lg:hidden dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-rose-800 dark:hover:bg-rose-950/60 dark:hover:text-rose-300"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>退出</span>
              </button>
            </div>
          </div>
        </header>

        {/* Mobile Nav Strip */}
        <nav
          className="flex shrink-0 gap-1 overflow-x-auto border-b border-slate-200 bg-white px-3 py-2 lg:hidden dark:border-slate-800 dark:bg-slate-900"
          aria-label="移动端主导航"
        >
          {items.map((item) => {
            const Icon = item.icon;
            const isActive = item.id === activeTab;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onTabChange(item.id)}
                className={`inline-flex shrink-0 items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  isActive
                    ? "bg-cyan-600 text-white hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                    : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}{item.id==="inbox" && !!badges?.inbox && " · "+badges.inbox}</span>
              </button>
            );
          })}
        </nav>

        {/* Page Body */}
        <main
          className={
            isWorkbenchTab
              ? "flex min-h-0 w-full flex-1 flex-col overflow-y-auto px-5 py-4 lg:overflow-hidden"
              : "min-h-0 w-full flex-1 overflow-y-auto px-5 pt-5 pb-6"
          }
        >
          {children}
        </main>
      </div>
    </div>
  );
}

export default AppShell;
