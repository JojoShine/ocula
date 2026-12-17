"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Activity, Inbox, Users, SlidersHorizontal,
  LayoutDashboard, Bell, PanelsTopLeft, Shield, Settings,
  BookOpen, ChevronRight, Menu, Search, X,
  ListTree,
  BellRing,
  Boxes,
  ChartNoAxesCombined,
  ChartSpline,
  Layers,
  LogOut,
  Network,
  Workflow,
  Radio,
  HeartPulse,
  ScanSearch,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  User,
} from "lucide-react";
import dynamic from "next/dynamic";
import { Input } from "@/components/ui/Input";
import { OculaLogo } from "@/components/ui/OculaLogo";
import { roleLabel } from "@/lib/incident-workflow";
import type { NavTabId } from "@/lib/ui-types";
import { ThemeToggle } from "@/components/ui/ThemeToggle";

const GuideContent = dynamic(() => import("./GuideContent"));

const NAV_GROUPS = [
  { label: "工作台", icon: LayoutDashboard },
  { label: "事件中心", icon: Bell },
  { label: "业务系统", icon: PanelsTopLeft },
  { label: "资产中心", icon: Layers },
  { label: "安全分析", icon: Shield },
  { label: "设置", icon: Settings },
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
    id: "inbox",
    group: "工作台",
    label: "我的通知",
    subtitle: "分派、协作、超时提醒与恢复验证",
    icon: Inbox,
  },
  {
    id: "incidents",
    group: "事件中心",
    label: "业务事件",
    subtitle: "事件中心 · 按业务关联 API、主机和服务异常，查看影响与事件时间线",
    icon: ListTree,
  },
  {
    id: "alerts",
    group: "事件中心",
    label: "告警明细",
    subtitle: "告警中心 · 主机、服务、SNMP 与 API 风险的统一跟踪和处置",
    icon: BellRing,
  },
  {
    id: "businesses",
    group: "业务系统",
    label: "业务列表",
    subtitle: "业务系统 · 管理业务归属、API 匹配规则、主机和服务依赖",
    icon: Boxes,
  },
  {
    id: "topology",
    group: "业务系统",
    label: "业务拓扑",
    subtitle: "查看 API 归属、业务系统和共享资源的关系",
    icon: Workflow,
  },
  {
    id: "assets",
    group: "资产中心",
    label: "API 资产",
    subtitle: "资产台账 · API 服务资产归属、影子接口治理与鉴权暴露面盘点",
    icon: Layers,
  },
  {
    id: "devices",
    group: "资产中心",
    label: "主机设备",
    subtitle: "设备管理 · 查看主机运行指标，管理 SSH 设备与探针",
    icon: ServerCog,
  },
  {
    id: "monitors",
    group: "资产中心",
    label: "服务与 SNMP",
    subtitle: "服务可用性、响应耗时和网络设备只读监控",
    icon: HeartPulse,
  },
  {
    id: "network",
    group: "资产中心",
    label: "网络流量",
    subtitle: "网络流量分析 · 对照整机收发带宽、API 请求与 HTTP 错误",
    icon: ChartSpline,
  },
  {
    id: "graph",
    group: "资产中心",
    label: "知识图谱",
    subtitle: "五层 API 资产—敏感字段—风险事实—规则交互溯源图谱",
    icon: Network,
  },
  {
    id: "facts",
    group: "安全分析",
    label: "风险发现",
    subtitle: "风险事实 · 已验证的风险事实工单、脱敏证据回溯与处置流转",
    icon: ShieldAlert,
  },
  {
    id: "attack-events",
    group: "安全分析",
    label: "攻击记录",
    subtitle: "攻击事件 · 查看攻击尝试、拦截与已证实影响",
    icon: ShieldCheck,
  },
  {
    id: "behavior",
    group: "安全分析",
    label: "API 行为",
    subtitle: "API 行为异常分析 · 接口访问基线、来源分布与高敏数据读取趋势",
    icon: ChartNoAxesCombined,
  },
  {
    id: "overview",
    group: "安全分析",
    label: "态势总览",
    subtitle: "全局风险指标、P0 优先事实与敏感数据暴露趋势",
    icon: Activity,
  },
  {
    id: "scans",
    group: "安全分析",
    label: "主动自查",
    subtitle: "白名单资产受控主动自查、每周定时体检与整改清单导出",
    icon: ScanSearch,
  },
  {
    id: "collectors",
    group: "安全分析",
    label: "采集与规则",
    subtitle: "管理日志源、导入 HAR、配置规则与白名单，查看被动检测结果和第三方告警",
    icon: SlidersHorizontal,
  },
  {
    id: "agents",
    group: "设置",
    label: "Agent 管理",
    subtitle: "节点状态、采集健康、安装包与版本升级",
    icon: Radio,
  },
  {
    id: "members",
    group: "设置",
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
  backHome?: () => void;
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
};

function Navigation({ current, onTabChange, badges, role, demoTabs }: NavigationProps) {
  const [query, setQuery] = useState("");
  const keyword = query.replace(/\s+/g, "").toLowerCase();
  const items = role ? NAV_ITEMS.filter(item => item.id === "incidents" || item.id === "inbox")
    : NAV_ITEMS.filter(item => !demoTabs || demoTabs.includes(item.id));
  const contains = (text: string) => text.replace(/\s+/g, "").toLowerCase().includes(keyword);
  const named = items.filter(item => contains(item.label) || contains(item.group));
  const matches = named.length ? named : items.filter(item => contains(item.subtitle));

  function select(item: NavItemConfig) {
    setQuery("");
    onTabChange(item.id);
  }

  function link(item: NavItemConfig, group?: typeof NAV_GROUPS[number]) {
    const Icon = group?.icon ?? item.icon;
    const active = group ? current.id !== "inbox" && current.group === group.label : item.id === current.id;
    return <button key={item.id} type="button" aria-current={active ? "page" : undefined}
      onClick={()=>select(item)}
      className={`flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-left text-sm transition-colors focus-visible:ring-2 focus-visible:ring-cyan-500 ${active
        ? "bg-cyan-50 font-semibold text-cyan-800 dark:bg-cyan-950/70 dark:text-cyan-300"
        : "font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"}`}>
      <Icon size={18} aria-hidden="true"/>
      {role && item.id==="incidents" ? "事件中心" : group?.label ?? item.label}
      {!group && <NavBadge label={item.label} count={badges?.[item.id]} />}
    </button>;
  }

  return <nav className="flex min-h-0 flex-1 flex-col gap-4 px-3 py-5" aria-label="主导航">
    {!role && <Input type="search" aria-label="搜索菜单" placeholder="搜索菜单" leftIcon={<Search size={16} />}
      value={query} onChange={event => setQuery(event.target.value)}
      onKeyDown={event=>{
        if (event.key==="Enter" && !event.nativeEvent.isComposing && matches.length===1) select(matches[0]);
        if (event.key==="Escape" && keyword) {event.preventDefault();setQuery("");}
      }}/>}
    <div className="flex min-h-0 flex-1 flex-col gap-1.5 overflow-y-auto overscroll-contain">
      {role || keyword ? matches.map(item=>link(item)) : NAV_GROUPS.map(group=>{
        const first = items.find(item=>item.group===group.label && item.id!=="inbox");
        return first && <div key={group.label} className={group.label==="设置"?"mt-auto border-t border-slate-200 pt-3 dark:border-slate-800":""}>
          {link(first,group)}
        </div>;
      })}
      {!matches.length && <p role="status" className="p-3 text-sm text-slate-500 dark:text-slate-400">未找到匹配的菜单</p>}
    </div>
  </nav>;
}

export function AppShell({
  activeTab,
  onTabChange,
  username, role, demoTabs, backHome,
  onLogout,
  badges,
  children,
}: AppShellProps) {
  const [loggingOut, setLoggingOut] = useState(false);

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
  const sections = NAV_ITEMS.filter(item=>item.group===currentNav.group && item.id!=="inbox" && (!demoTabs || demoTabs.includes(item.id)));
  const showSections = !role && activeTab!=="inbox" && sections.length>1;
  const main = useRef<HTMLElement>(null);
  const homeScroll = useRef(0);
  React.useLayoutEffect(()=>{
    const el=main.current;
    if (!el) return;
    if (!backHome && activeTab!=="health") homeScroll.current=0;
    el.scrollTop=activeTab==="health"?homeScroll.current:0;
  },[activeTab,backHome!==undefined]);

  const isWorkbenchTab =
    activeTab === "graph" || activeTab === "assets" || activeTab === "facts" || activeTab === "behavior";

  return (
    <div className="flex h-dvh w-full overflow-hidden bg-slate-50 text-slate-900 transition-colors duration-150 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden h-dvh w-56 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        {/* Brand Header */}
        <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-slate-200 px-4 dark:border-slate-800">
          <OculaLogo size={40} showWordmark className="min-w-0" />
        </div>
        <Navigation demoTabs={demoTabs} current={currentNav} role={role} badges={badges} onTabChange={selectTab} />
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
          {menuOpen && <Navigation demoTabs={demoTabs} current={currentNav} role={role} badges={badges} onTabChange={selectTab} />}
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
          <div className="flex h-full w-full items-center justify-between gap-1 px-2 sm:gap-4 sm:px-5">
            <div className="flex min-w-0 items-center gap-1 sm:gap-3">
              <button
                type="button"
                aria-label="打开菜单"
                aria-haspopup="dialog"
                aria-expanded={menuOpen}
                onClick={() => { setMenuOpen(true); drawer.current?.showModal(); }}
                className="relative -ml-2 shrink-0 rounded-lg p-2 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
              >
                <Menu size={20} />
                {role && !!badges?.inbox && <span className="absolute right-1 top-1 h-2 w-2 rounded-full bg-cyan-500" />}
              </button>
              {backHome && <button onClick={backHome} className="flex shrink-0 items-center gap-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300" aria-label="返回工作台">
                <ChevronRight className="rotate-180" size={16}/><span className="hidden sm:inline">工作台</span>
              </button>}
              <div className="min-w-0">
                <h1 className="flex items-center gap-2 text-base font-semibold">
                  <span className="truncate">{role ? activeTab==="inbox"?"我的通知":"事件中心" : activeTab==="inbox"?currentNav.label:currentNav.group}</span>
                  {showSections && <span className="hidden items-center gap-2 text-sm font-normal text-slate-500 sm:flex dark:text-slate-400">
                    <ChevronRight size={14}/>{currentNav.label}
                  </span>}
                </h1>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1 sm:gap-2">
              {!role && !demoTabs && <button onClick={()=>selectTab("inbox")} title="我的通知"
                aria-label={"我的通知 "+(badges?.inbox??0)} aria-current={activeTab==="inbox"?"page":undefined}
                className="relative rounded-lg p-2 hover:bg-slate-100 aria-[current=page]:text-cyan-600 dark:hover:bg-slate-800 dark:aria-[current=page]:text-cyan-300">
                <Bell size={17}/>{!!badges?.inbox && <span className="absolute -right-1 -top-1 min-w-4 rounded-full bg-cyan-700 px-1 text-[10px] leading-4 text-white">{badges.inbox>99?"99+":badges.inbox}</span>}
              </button>}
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
              <ThemeToggle variant="header"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700" />
              <span className="hidden max-w-48 items-center gap-2 border-l border-slate-200 pl-3 text-xs dark:border-slate-700 lg:flex">
                <User size={16} className="shrink-0"/><span className="truncate">{username}</span>
                <span className="shrink-0 text-slate-500 dark:text-slate-400">{demoTabs ? "只读访客" : roleLabel(role??"admin")}</span>
              </span>
              <button
                type="button"
                aria-label={demoTabs?"退出演示":"退出登录"} onClick={handleLogout}
                disabled={loggingOut}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-rose-800 dark:hover:bg-rose-950/60 dark:hover:text-rose-300"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">{demoTabs?"退出演示":"退出登录"}</span>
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
        {showSections && <nav aria-label={currentNav.group+"分栏"} className="flex shrink-0 flex-wrap gap-x-4 border-b border-slate-200 bg-white px-3 sm:gap-x-6 sm:px-5 dark:border-slate-800 dark:bg-slate-900">
          {sections.map(item=><button key={item.id} aria-current={item.id===activeTab?"page":undefined}
            onClick={()=>selectTab(item.id)} className="border-b-2 border-transparent py-3 text-xs font-medium text-slate-500 hover:text-cyan-700 aria-[current=page]:border-cyan-600 aria-[current=page]:text-cyan-700 sm:text-sm dark:text-slate-400 dark:hover:text-cyan-300 dark:aria-[current=page]:border-cyan-400 dark:aria-[current=page]:text-cyan-300">
            {item.label}
          </button>)}
        </nav>}
        <main ref={main} onClickCapture={event=>{
            if (activeTab==="health") homeScroll.current=event.currentTarget.scrollTop;
          }}
          className={
            isWorkbenchTab
              ? "flex min-h-0 w-full flex-1 flex-col overflow-y-auto px-3 py-4 sm:px-5 lg:overflow-hidden"
              : "min-h-0 w-full flex-1 overflow-y-auto px-3 pt-4 pb-6 sm:px-5 sm:pt-5"
          }
        >
          {children}
        </main>
      </div>
    </div>
  );
}

export default AppShell;
