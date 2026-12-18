"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Activity, Inbox, Users, SlidersHorizontal,
  Bell,
  BookOpen, ChevronDown, ChevronRight, Menu, Search, X,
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

const NAV_GROUPS = ["工作台","事件中心","业务系统","资产中心","安全分析","设置"] as const;

interface NavItemConfig {
  group: (typeof NAV_GROUPS)[number];
  id: NavTabId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItemConfig[] = [
  {
    id: "health",
    group: "工作台",
    label: "运行看板",
    subtitle: "业务总览 · 按业务查看请求、错误率、可用性和待处置风险",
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
    id: "observations",
    group: "安全分析",
    label: "流量与外联",
    subtitle: "核对请求用途、敏感读取与主动外联，查看关联证据",
    icon: Radio,
  },
  {
    id: "baselines",
    group: "安全分析",
    label: "行为基线",
    subtitle: "比较同期行为，核实偏离并管理学习样本",
    icon: ChartSpline,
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

function availableItems({role,demoTabs}:Pick<AppShellProps,"role"|"demoTabs">) {
  return NAV_ITEMS.filter(item=>role ? item.id==="incidents" || item.id==="inbox" : !demoTabs || demoTabs.includes(item.id));
}

function PageLink({item,current,badges,onTabChange,role}:NavigationProps & {item:NavItemConfig}) {
  const Icon=item.icon;
  return <button type="button" onMouseDown={e=>e.currentTarget.focus()} aria-current={item.id===current.id?"page":undefined} onClick={()=>onTabChange(item.id)}
    className="flex min-h-11 items-center gap-3 rounded-lg px-3 text-left text-sm font-medium text-slate-600 hover:bg-slate-100 aria-[current=page]:text-cyan-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:aria-[current=page]:text-cyan-300">
    <Icon className="size-4"/>
    {role && item.id==="incidents" ? "事件中心" : item.label}
    <NavBadge label={item.label} count={badges?.[item.id]}/>
  </button>;
}

function Navigation(props:NavigationProps) {
  const [query,setQuery]=useState("");
  const keyword=query.replace(/\s+/g,"").toLowerCase();
  const items=availableItems(props);
  const contains=(text:string)=>text.replace(/\s+/g,"").toLowerCase().includes(keyword);
  const named=items.filter(item=>contains(item.label)||contains(item.group));
  const matches=named.length?named:items.filter(item=>contains(item.subtitle));
  return <nav aria-label="页面目录" className="flex min-h-0 flex-1 flex-col gap-3 px-3 py-4">
    {!props.role && <Input autoFocus type="search" aria-label="搜索菜单" placeholder="搜索页面或功能" leftIcon={<Search size={16}/>}
      value={query} onChange={event=>setQuery(event.target.value)}
      onKeyDown={event=>{
        if (event.key==="Enter" && !event.nativeEvent.isComposing && matches.length===1) {event.preventDefault();props.onTabChange(matches[0].id);}
        if (event.key==="Escape" && keyword) {event.preventDefault();setQuery("");}
      }}/>}
    <div className="min-h-0 overflow-y-auto overscroll-contain">
      {NAV_GROUPS.map(label=>{
        const group=matches.filter(item=>item.group===label);
        return group.length>0 && <div key={label}>
          {!props.role && <h3 className="px-3 pb-1 pt-3 text-xs text-slate-500 dark:text-slate-400">{label}</h3>}
          <div className="grid lg:grid-cols-2">{group.map(item=><PageLink key={item.id} item={item} {...props}/>)}</div>
        </div>;
      })}
      {!matches.length && <p role="status" className="p-3 text-sm text-slate-500 dark:text-slate-400">未找到匹配的菜单</p>}
    </div>
  </nav>;
}

const utility="inline-flex items-center justify-center rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800";
const popup="absolute top-full mt-1 rounded-xl border border-slate-200 bg-white p-1.5 shadow-xl dark:border-slate-700 dark:bg-slate-900";

function TopNav(props:NavigationProps) {
  const [open,setOpen]=useState("");
  const items=availableItems(props);
  return <nav className="hidden h-full items-center gap-1 lg:flex xl:gap-3" aria-label="主导航">
    {props.role ? items.map(item=><PageLink key={item.id} item={item} {...props}/>) : NAV_GROUPS.map(label=>{
      const pages=items.filter(item=>item.group===label && item.id!=="inbox");
      if (!pages.length) return null;
      const selected=pages.some(item=>item.id===props.current.id);
      const multiple=pages.length>1;
      const expanded=open===label;
      return <div key={label} className="relative h-full" onBlur={e=>{
        if (!e.currentTarget.contains(e.relatedTarget)) setOpen("");
      }} onKeyDown={e=>{
        if (e.key==="Escape") {setOpen("");e.currentTarget.querySelector("button")?.focus();}
      }}>
        <button type="button" aria-current={selected?"page":undefined} aria-expanded={multiple?expanded:undefined}
          onClick={e=>{
            e.currentTarget.focus();
            if (multiple) setOpen(expanded?"":label);
            else props.onTabChange(pages[0].id);
          }}
          className="relative flex h-full items-center gap-1 whitespace-nowrap px-2 text-sm font-medium text-slate-600 hover:text-cyan-700 aria-[current=page]:font-semibold aria-[current=page]:text-cyan-700 dark:text-slate-300 dark:hover:text-cyan-300 dark:aria-[current=page]:text-cyan-300 xl:px-3">
          {label}{multiple && <ChevronDown size={13} className={expanded?"rotate-180":"opacity-70"}/>}
          {selected && <span className="absolute inset-x-2 bottom-0 h-0.5 bg-cyan-500"/>}
        </button>
        {expanded && <div aria-label={label+"页面"} role="group" className={popup+(pages.length>4?" -left-24 grid w-96 grid-cols-2":" left-0 grid w-48")}>
          {pages.map(item=><PageLink key={item.id} {...props} item={item} onTabChange={id=>{setOpen("");props.onTabChange(id);}}/>)}
        </div>}
      </div>;
    })}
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

  const [account,setAccount]=useState(false);
  function openMenu() {
    setMenuOpen(true);
    drawer.current?.showModal();
  }
  useEffect(()=>{
    function shortcut(event:KeyboardEvent) {
      if (role || !(event.ctrlKey || event.metaKey) || event.key.toLowerCase()!=="k" || document.querySelector("dialog[open]")) return;
      event.preventDefault();
      openMenu();
    }
    document.addEventListener("keydown",shortcut);
    return ()=>document.removeEventListener("keydown",shortcut);
  },[role]);

  const selectTab = (tab: NavTabId) => {
    drawer.current?.close();
    onTabChange(tab);
  };

  const currentNav =
    NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];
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
      <dialog
        ref={drawer}
        aria-label="导航菜单"
        onClose={event => { if (!event.currentTarget.open) setMenuOpen(false); }}
        onClick={event => { if (event.target === event.currentTarget) drawer.current?.close(); }}
        className="m-0 h-dvh max-h-none w-80 max-w-[90vw] lg:m-auto lg:h-[74dvh] lg:w-[34rem] lg:rounded-xl bg-white p-0 text-slate-900 shadow-xl backdrop:bg-slate-950/60 dark:bg-slate-900 dark:text-slate-100"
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

      <div className="flex h-dvh min-w-0 flex-1 flex-col overflow-hidden">
        <header className="relative z-30 flex h-14 shrink-0 items-center gap-2 border-b border-slate-200 bg-white px-3 sm:px-5 lg:gap-6 xl:px-7 dark:border-slate-800 dark:bg-slate-900">
          <button type="button" aria-label="打开菜单" aria-haspopup="dialog" aria-expanded={menuOpen}
            onClick={openMenu} className={utility+" -ml-2 lg:hidden"}><Menu size={20}/></button>
          <div className="hidden sm:block"><OculaLogo size={33} showWordmark/></div>
          <TopNav demoTabs={demoTabs} current={currentNav} role={role} badges={badges} onTabChange={selectTab}/>
          {demoTabs && <span className="whitespace-nowrap rounded-md bg-cyan-500/10 px-2 py-1 text-xs text-cyan-800 dark:text-cyan-300" title="模拟数据 · 只读体验"><span className="hidden xl:inline">模拟数据 · </span>只读访客</span>}
          <div className="ml-auto flex shrink-0 items-center gap-0.5 sm:gap-1.5">
            {!role && <button type="button" aria-label="搜索菜单" aria-haspopup="dialog" title="搜索菜单 (Ctrl / ⌘ K)"
              className={utility+" hidden lg:inline-flex"} onClick={openMenu}><Search size={17}/></button>}
            {!role && !demoTabs && <button onClick={()=>selectTab("inbox")} title="我的通知"
              aria-label={"我的通知 "+(badges?.inbox??0)} aria-current={activeTab==="inbox"?"page":undefined}
              className={utility+" relative aria-[current=page]:text-cyan-600 dark:aria-[current=page]:text-cyan-300"}>
              <Bell size={17}/>{!!badges?.inbox && <span className="absolute -right-1 -top-1 min-w-4 rounded-full bg-cyan-700 px-1 text-[10px] leading-4 text-white">{badges.inbox>99?"99+":badges.inbox}</span>}
            </button>}
            <button type="button" aria-label="操作指南" aria-haspopup="dialog" title="操作指南"
              onClick={()=>{setGuideOpen(true);guide.current?.showModal();}} className={utility}><BookOpen size={17}/></button>
            <ThemeToggle variant="sidebar" className={utility+" [&_svg]:size-4"}/>
            {demoTabs ? <button type="button" onClick={handleLogout} disabled={loggingOut} className={utility+" gap-1.5 text-xs"}>
              <LogOut size={15}/>退出演示
            </button> : <div className="relative ml-1 border-l border-slate-200 pl-2 dark:border-slate-800"
              onBlur={e=>{if (!e.currentTarget.contains(e.relatedTarget)) setAccount(false);}}
              onKeyDown={e=>{if (e.key==="Escape") {setAccount(false);e.currentTarget.querySelector("button")?.focus();}}}>
              <button type="button" aria-label={"账号 "+username} aria-expanded={account} onClick={e=>{e.currentTarget.focus();setAccount(!account);}} className={utility+" gap-1"}>
                <User size={17}/><ChevronDown size={12}/>
              </button>
              {account && <div className={popup+" right-0 w-52 text-sm"}>
                <p className="break-all px-3 py-2 font-medium">{username}<span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">{roleLabel(role??"admin")}</span></p>
                <button type="button" onMouseDown={e=>e.currentTarget.focus()} onClick={handleLogout} disabled={loggingOut} className={utility+" w-full gap-2"}><LogOut size={15}/>退出登录</button>
              </div>}
            </div>}
          </div>
        </header>
        {activeTab!=="health" && <div className="flex shrink-0 items-center gap-3 px-3 pt-3 sm:px-5">
          {backHome && <button onClick={backHome} className="flex items-center gap-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300">
            <ChevronRight className="rotate-180" size={14}/>返回工作台
          </button>}
          <h1 className="text-base font-semibold">{role && activeTab==="incidents"?"事件中心":currentNav.label}</h1>
        </div>}

        <main ref={main} onClickCapture={event=>{
            if (activeTab==="health") homeScroll.current=event.currentTarget.scrollTop;
          }}
          className={
            activeTab==="health" ? "min-h-0 w-full flex-1 overflow-y-auto" : isWorkbenchTab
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
