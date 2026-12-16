"use client";

import React, { useEffect, useId, useRef, useState } from "react";
import {
  Activity, Inbox, Users, SlidersHorizontal,
  LayoutDashboard, Bell, PanelsTopLeft, Shield, Server, Settings,
  BookOpen, ChevronRight, Menu, Search, X,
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
import dynamic from "next/dynamic";
import { Input } from "@/components/ui/Input";
import { OculaLogo } from "@/components/ui/OculaLogo";
import { roleLabel } from "@/lib/incident-workflow";
import type { NavTabId, ThemeMode } from "@/lib/ui-types";

export const THEME_STORAGE_KEY = "ocula-theme";

const GuideContent = dynamic(() => import("./GuideContent"));

const NAV_GROUPS = [
  { label: "工作台", icon: LayoutDashboard },
  { label: "事件与告警", icon: Bell },
  { label: "业务与资产", icon: PanelsTopLeft },
  { label: "风险分析", icon: Shield },
  { label: "基础设施", icon: Server },
  { label: "系统管理", icon: Settings },
] as const;

interface NavItemConfig {
  group: (typeof NAV_GROUPS)[number]["label"];
  id: NavTabId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItemConfig[] = [
  {
    id: "health",
    group: "工作台",
    label: "业务总览",
    subtitle: "按业务查看请求、错误率、可用性和待处置风险",
    icon: HeartPulse,
  },
  {
    id: "overview",
    group: "工作台",
    label: "态势总览",
    subtitle: "全局风险指标、P0 优先事实与敏感数据暴露趋势",
    icon: Activity,
  },
  {
    id: "inbox",
    group: "工作台",
    label: "我的通知",
    subtitle: "分派、协作、超时提醒与恢复验证",
    icon: Inbox,
  },
  {
    id: "incidents",
    group: "事件与告警",
    label: "事件中心",
    subtitle: "按业务关联 API、主机和服务异常，查看影响与事件时间线",
    icon: ListTree,
  },
  {
    id: "alerts",
    group: "事件与告警",
    label: "告警中心",
    subtitle: "主机、服务、SNMP 与 API 风险的统一跟踪和处置",
    icon: BellRing,
  },
  {
    id: "attack-events",
    group: "事件与告警",
    label: "攻击事件",
    subtitle: "查看攻击尝试、拦截与已证实影响",
    icon: ShieldCheck,
  },
  {
    id: "businesses",
    group: "业务与资产",
    label: "业务系统",
    subtitle: "管理业务归属、API 匹配规则、主机和服务依赖",
    icon: Boxes,
  },
  {
    id: "topology",
    group: "业务与资产",
    label: "业务拓扑",
    subtitle: "查看 API 归属、业务系统和共享资源的关系",
    icon: Workflow,
  },
  {
    id: "assets",
    group: "业务与资产",
    label: "资产台账",
    subtitle: "API 服务资产归属、影子接口治理与鉴权暴露面盘点",
    icon: Layers,
  },
  {
    id: "graph",
    group: "业务与资产",
    label: "知识图谱",
    subtitle: "五层 API 资产—敏感字段—风险事实—规则交互溯源图谱",
    icon: Network,
  },
  {
    id: "facts",
    group: "风险分析",
    label: "风险事实",
    subtitle: "已验证的风险事实工单、脱敏证据回溯与处置流转",
    icon: ShieldAlert,
  },
  {
    id: "behavior",
    group: "风险分析",
    label: "API 行为异常分析",
    subtitle: "接口访问基线、来源分布与高敏数据读取趋势",
    icon: ChartNoAxesCombined,
  },
  {
    id: "scans",
    group: "风险分析",
    label: "主动自查",
    subtitle: "白名单资产受控主动自查、每周定时体检与整改清单导出",
    icon: ScanSearch,
  },
  {
    id: "devices",
    group: "基础设施",
    label: "设备管理",
    subtitle: "查看主机运行指标，管理 SSH 设备与探针",
    icon: ServerCog,
  },
  {
    id: "monitors",
    group: "基础设施",
    label: "服务与 SNMP",
    subtitle: "服务可用性、响应耗时和网络设备只读监控",
    icon: HeartPulse,
  },
  {
    id: "network",
    group: "基础设施",
    label: "网络流量分析",
    subtitle: "对照整机收发带宽、API 请求与 HTTP 错误",
    icon: ChartSpline,
  },
  {
    id: "agents",
    group: "系统管理",
    label: "Agent 管理",
    subtitle: "节点状态、采集健康、安装包与版本升级",
    icon: Radio,
  },
  {
    id: "collectors",
    group: "系统管理",
    label: "采集与规则",
    subtitle: "日志源、HAR 离线导入、检测规则与白名单管理",
    icon: SlidersHorizontal,
  },
  {
    id: "members",
    group: "系统管理",
    label: "协作成员",
    subtitle: "管理事件处置角色和可访问的业务",
    icon: Users,
  },
];

export interface AppShellProps {
  activeTab: NavTabId;
  onTabChange: (tab: NavTabId) => void;
  username: string;
  role?:string;
  demoTabs?: readonly NavTabId[];
  onLogout: () => void | Promise<void>;
  badges?: Partial<Record<NavTabId, number>>;
  children: React.ReactNode;
}

function NavBadge({ count, label }: { count?: number; label: string }) {
  if (!count || count < 1) return null;
  return (
    <span title={`${label} ${count}`} className="ml-auto shrink-0 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-semibold tabular-nums text-slate-600 dark:bg-slate-800 dark:text-slate-300">
      {count > 99 ? "99+" : count}
    </span>
  );
}

type NavigationProps = Pick<AppShellProps, "onTabChange" | "badges" | "role" | "demoTabs"> & {
  current: NavItemConfig;
  expanded: NavItemConfig["group"][];
  toggle: (group: NavItemConfig["group"]) => void;
};

function Navigation({ current, onTabChange, badges, role, demoTabs, expanded, toggle }: NavigationProps) {
  const id = useId();
  const openSection = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const keyword = query.replace(/\s+/g, "").toLowerCase();
  const items = role ? NAV_ITEMS.filter(item => item.id === "incidents" || item.id === "inbox")
    : demoTabs ? NAV_ITEMS.filter(item => demoTabs.includes(item.id)) : NAV_ITEMS;
  const contains = (text: string) => text.replace(/\s+/g, "").toLowerCase().includes(keyword);
  const named = items.filter(item => contains(item.label) || contains(item.group));
  const matches = named.length ? named : items.filter(item => contains(item.subtitle));

  useEffect(() => {
    if (!keyword) openSection.current?.scrollIntoView({ block: "nearest" });
  }, [current.id, keyword]);

  function select(item: NavItemConfig) {
    setQuery("");
    if (!expanded.includes(item.group)) toggle(item.group);
    onTabChange(item.id);
  }

  function link(item: NavItemConfig) {
    const Icon = item.icon;
    const active = item.id === current.id;
    return (
      <button
        key={item.id}
        type="button"
        aria-current={active ? "page" : undefined}
        onClick={() => select(item)}
        className={`flex min-h-10 w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm transition-colors focus-visible:ring-2 focus-visible:ring-cyan-500 ${
          active
            ? "bg-cyan-50 font-semibold text-cyan-800 dark:bg-cyan-950/70 dark:text-cyan-300"
            : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
        }`}
      >
        <Icon className={`h-4 w-4 shrink-0 ${active ? "text-cyan-600 dark:text-cyan-400" : "text-slate-400"}`} />
        <span>{item.label}</span>
        <NavBadge label={item.label} count={badges?.[item.id]} />
      </button>
    );
  }

  return (
    <nav className="flex min-h-0 flex-1 flex-col gap-3 px-3 py-4" aria-label="主导航">
      {!role && (
        <Input
          type="search"
          aria-label="搜索菜单"
          placeholder="搜索菜单"
          leftIcon={<Search size={16} />}
          value={query}
          onChange={event => setQuery(event.target.value)}
          onKeyDown={event => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing && matches.length === 1) {
              event.preventDefault();
              select(matches[0]);
            }
          }}
        />
      )}
      <div className="min-h-0 flex-1 space-y-1 overflow-y-auto overscroll-contain">
        {role ? items.map(link) : NAV_GROUPS.map(({ label, icon: Icon }, index) => {
          const links = matches.filter(item => item.group === label);
          if (!links.length) return null;
          const open = expanded.includes(label);
          const panelId = `${id}-${index}`;
          return (
            <div key={label} ref={current.group === label ? openSection : undefined}>
              {keyword ? (
                <div className="px-3 pb-1 pt-3 text-xs font-semibold text-slate-500 dark:text-slate-400">{label}</div>
              ) : (
                <button
                  type="button"
                  aria-expanded={open}
                  aria-controls={panelId}
                  onClick={() => toggle(label)}
                  className={`flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-left text-sm font-semibold transition-colors hover:bg-slate-100 dark:hover:bg-slate-800 ${
                    current.group === label ? "text-cyan-700 dark:text-cyan-300" : "text-slate-800 dark:text-slate-200"
                  }`}
                >
                  <Icon size={18} />
                  <span className="flex-1">{label}</span>
                  {!open && links.map(item => <NavBadge key={item.id} label={item.label} count={badges?.[item.id]} />)}
                  <ChevronRight size={16} className={`text-slate-400 motion-safe:transition-transform ${open ? "rotate-90" : ""}`} />
                </button>
              )}
              <div id={panelId} hidden={!keyword && !open} className="ml-5 space-y-0.5 border-l border-slate-200 pl-2 dark:border-slate-700">
                {links.map(link)}
              </div>
            </div>
          );
        })}
        {!matches.length && <p role="status" className="p-3 text-sm text-slate-500 dark:text-slate-400">未找到匹配的菜单</p>}
      </div>
    </nav>
  );
}

export function AppShell({
  activeTab,
  onTabChange,
  username, role, demoTabs,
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

  const guide = useRef<HTMLDialogElement>(null);
  const [guideOpen, setGuideOpen] = useState(false);
  const drawer = useRef<HTMLDialogElement>(null);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    if (!menuOpen) return;
    const desktop = window.matchMedia("(min-width: 1024px)");
    const closeOnDesktop = () => { if (desktop.matches) drawer.current?.close(); };
    desktop.addEventListener("change", closeOnDesktop);
    return () => desktop.removeEventListener("change", closeOnDesktop);
  }, [menuOpen]);

  const selectTab = (tab: NavTabId) => {
    drawer.current?.close();
    onTabChange(tab);
  };

  const currentNav =
    NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];
  const [expanded, setExpanded] = useState<NavItemConfig["group"][]>([currentNav.group]);
  const toggle = (group: NavItemConfig["group"]) => {
    setExpanded(prev => prev.includes(group) ? prev.filter(g => g !== group) : [...prev, group]);
  };
  useEffect(() => {
    setExpanded(prev => prev.includes(currentNav.group) ? prev : [...prev, currentNav.group]);
  }, [currentNav.group]);

  const isWorkbenchTab =
    activeTab === "graph" || activeTab === "assets" || activeTab === "facts" || activeTab === "behavior";

  return (
    <div className="flex h-dvh w-full overflow-hidden bg-slate-50 text-slate-900 transition-colors duration-150 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden h-dvh w-64 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        {/* Brand Header */}
        <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-slate-200 px-4 dark:border-slate-800">
          <OculaLogo size={38} showWordmark subtitle="API 风险事实知识图谱" className="min-w-0" />
          <span className="shrink-0 rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/70 dark:text-cyan-300">
            V1
          </span>
        </div>

        <Navigation demoTabs={demoTabs} expanded={expanded} toggle={toggle} current={currentNav} role={role} badges={badges} onTabChange={selectTab} />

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
                  {demoTabs ? "只读访客" : roleLabel(role??"admin")}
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
            <span>{loggingOut ? "正在退出..." : demoTabs ? "退出演示" : "退出登录"}</span>
          </button>
        </div>
      </aside>

      <dialog
        ref={drawer}
        aria-label="导航菜单"
        onClose={event => { if (!event.currentTarget.open) setMenuOpen(false); }}
        onClick={event => { if (event.target === event.currentTarget) drawer.current?.close(); }}
        className="m-0 h-dvh max-h-none w-80 max-w-[90vw] bg-white p-0 text-slate-900 shadow-xl backdrop:bg-slate-950/60 dark:bg-slate-900 dark:text-slate-100"
      >
        <div className="flex h-full flex-col">
          <div className="flex h-16 shrink-0 items-center justify-between border-b border-slate-200 px-4 dark:border-slate-800">
            <OculaLogo size={32} showWordmark />
            <button type="button" aria-label="关闭菜单" onClick={() => drawer.current?.close()} className="rounded-lg p-2 hover:bg-slate-100 dark:hover:bg-slate-800">
              <X size={20} />
            </button>
          </div>
          {menuOpen && <Navigation demoTabs={demoTabs} expanded={expanded} toggle={toggle} current={currentNav} role={role} badges={badges} onTabChange={selectTab} />}
        </div>
      </dialog>

      <dialog
        ref={guide}
        aria-label="操作指南"
        onClose={() => setGuideOpen(false)}
        onClick={event => { if (event.target === event.currentTarget) guide.current?.close(); }}
        className="m-auto h-dvh max-h-none w-full max-w-none overflow-hidden bg-white p-0 text-slate-900 shadow-xl backdrop:bg-slate-950/60 sm:h-[88dvh] sm:w-[94vw] sm:max-w-6xl sm:rounded-xl dark:bg-slate-900 dark:text-slate-100"
      >
        <div className="flex h-full flex-col">
          <div className="flex shrink-0 items-center gap-2 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <BookOpen className="size-5 text-cyan-700 dark:text-cyan-400" />
            <h2 className="font-semibold">操作指南</h2>
            <button type="button" aria-label="关闭指南" onClick={() => guide.current?.close()}
              className="ml-auto rounded-lg p-2 hover:bg-slate-100 dark:hover:bg-slate-800">
              <X size={18} />
            </button>
          </div>
          {guideOpen && <GuideContent />}
        </div>
      </dialog>

      {/* Main Content Area */}
      <div className="flex h-dvh min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Bar */}
        <header className="relative z-20 h-16 shrink-0 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
          <div className="flex h-full w-full items-center justify-between gap-4 px-5">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                aria-label="打开菜单"
                aria-haspopup="dialog"
                aria-expanded={menuOpen}
                onClick={() => { setMenuOpen(true); drawer.current?.showModal(); }}
                className="relative -ml-2 shrink-0 rounded-lg p-2 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
              >
                <Menu size={20} />
                {!!badges?.inbox && <span className="absolute right-1 top-1 h-2 w-2 rounded-full bg-cyan-500" />}
              </button>
              <div className="min-w-0">
                <h1 className="truncate text-base font-semibold text-slate-900 dark:text-slate-100">
                  {!role && (
                    <span className="mr-2 hidden items-center gap-2 text-sm font-normal text-slate-500 sm:inline-flex dark:text-slate-400">
                      {currentNav.group}<ChevronRight size={14} />
                    </span>
                  )}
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
                aria-label="操作指南"
                aria-haspopup="dialog"
                onClick={() => { setGuideOpen(true); guide.current?.showModal(); }}
                title="操作指南"
                className="inline-flex items-center gap-1.5 rounded-lg px-2 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <BookOpen className="size-4" aria-hidden="true" />
                <span className="hidden sm:inline">操作指南</span>
              </button>
              <button
                type="button"
                onClick={toggleTheme}
                aria-label={theme === "dark" ? "切换至亮色模式" : "切换至深色模式"}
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

        {demoTabs && (
          <div className="flex shrink-0 items-center gap-2 border-b border-cyan-600/20 bg-cyan-50 px-5 py-2.5 text-xs text-cyan-900 dark:bg-cyan-400/10 dark:text-cyan-200">
            <Radio size={15} aria-hidden="true"/>
            <strong>在线演示</strong>
            <span>模拟数据 · 只读体验</span>
            <button type="button" className="ml-auto font-medium hover:underline" onClick={handleLogout}>返回控制台 →</button>
          </div>
        )}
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
