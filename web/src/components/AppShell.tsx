"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  ClipboardCheck, Activity, Inbox, Users, SlidersHorizontal,
  Bell, KeyRound,
  BookOpen, ChevronDown, ChevronRight, Menu, Search, X,
  ListTree,
  BellRing, Radar,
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

const NAV_GROUPS = ["工作台","事件中心","资产中心","安全分析","系统设置"] as const;

interface NavItemConfig {
  group: (typeof NAV_GROUPS)[number];
  id: NavTabId;
  parent?:NavTabId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItemConfig[] = [
  {
    id: "health",
    group: "工作台",
    label: "综合看板",
    subtitle: "运行看板、运行态势 · 按业务查看请求、错误率、可用性和待处置风险",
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
    id:"attack-attempts", parent:"attack-events", group:"安全分析", label:"攻击尝试",
    subtitle:"按规则和接口汇总可疑请求，查看业务结果和证据", icon:ShieldAlert,
  },
  {
    id: "alerts",
    group: "事件中心",
    label: "告警明细",
    subtitle: "告警中心 · 主机资源、采集断连与服务监控运行态告警跟踪",
    icon: BellRing,
  },
  {
    id: "businesses",
    group: "资产中心",
    label: "业务系统",
    subtitle: "业务列表 · 管理业务归属、API 匹配规则、主机和服务依赖",
    icon: Boxes,
  },
  {
    id: "topology",
    parent: "businesses",
    group: "资产中心",
    label: "业务拓扑",
    subtitle: "查看 API 归属、业务系统和共享资源的关系",
    icon: Workflow,
  },
  {
    id: "assets",
    group: "资产中心",
    label: "API 资产",
    subtitle: "接口清单、资产台账 · 按业务系统或路径查找接口、反代链路与报文",
    icon: Layers,
  },
  {
    id: "field-review",
    parent: "assets",
    group: "资产中心",
    label: "敏感数据治理",
    subtitle: "敏感字段复核 · 核实识别结果、排除误识别并查看历史",
    icon: ClipboardCheck,
  },
  {
    id: "devices",
    group: "资产中心",
    label: "主机设备",
    subtitle: "主机列表、设备管理 · 查看主机运行指标，管理 SSH 设备与探针",
    icon: ServerCog,
  },
  {
    id: "monitors",
    group: "资产中心",
    label: "服务监控",
    subtitle: "HTTP、HTTPS、TCP 和 ICMP 可用性与响应耗时",
    icon: HeartPulse,
  },
  {
    id: "network",
    parent: "devices",
    group: "资产中心",
    label: "网络流量",
    subtitle: "网络流量分析 · 对照整机收发带宽、API 请求与 HTTP 错误",
    icon: ChartSpline,
  },
  { id:"scans", group:"资产中心", label:"主动自查", subtitle:"资产授权、自查计划与整改清单", icon:ScanSearch },
  { id:"facts", group:"安全分析", label:"风险研判", subtitle:"风险发现、待研判风险、已处置风险与证据", icon:ShieldAlert },
  { id:"external-alerts", group:"安全分析", label:"第三方告警", subtitle:"待核对目标、来源记录、已忽略告警与推送配置", icon:Radar },
  { id:"ip-guard", group:"安全分析", label:"IP 封禁", subtitle:"高频 SQL 注入阈值发现、手动限时封禁和站点白名单", icon:ShieldAlert },
  { id:"attack-events", group:"安全分析", label:"攻击分析", subtitle:"攻击记录、接口汇总（攻击尝试）、来源、目标与攻击链路", icon:ShieldCheck },
  { id:"behavior", group:"安全分析", label:"行为分析", subtitle:"API 行为、用户画像、敏感数据行为、流量分类与权限", icon:ChartNoAxesCombined },
  { id:"observations", group:"安全分析", label:"外联分析", subtitle:"流量与外联、异常外联、外联记录、通信拓扑与外联白名单", icon:Radio },
  { id:"agents", group:"系统设置", label:"Agent 管理", subtitle:"节点状态、日志源、部署、采集质量与关联质量", icon:Radio },
  { id:"collectors", group:"系统设置", label:"检测规则", subtitle:"采集与规则、规则库与白名单、HAR 离线导入、被动检测", icon:SlidersHorizontal },
  { id:"engines", group:"系统设置", label:"检测引擎", subtitle:"检测引擎管理与第三方告警", icon:Activity },
  { id:"graph", parent:"assets", group:"资产中心", label:"关联溯源", subtitle:"知识图谱、API 资产与风险关系", icon:Network },
  { id:"baselines", parent:"behavior", group:"安全分析", label:"行为基线", subtitle:"偏离核实、学习样本与基线管理", icon:ChartSpline },
  {
    id: "members",
    group: "系统设置",
    label: "账号与权限",
    subtitle: "管理协作员、只读账号与业务授权",
    icon: Users,
  },
];

export interface AppShellProps {
  activeTab: NavTabId;
  onTabChange: (tab: NavTabId) => void;
  username: string;
  role?:string;
  demoTabs?: readonly NavTabId[];
  demoControls?: React.ReactNode;
  backHome?: () => void;
  onChangePassword?: () => void;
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

export function availableItems({role,demoTabs}:Pick<AppShellProps,"role"|"demoTabs">,search=false) {
  if(role==="reset")return [];
  if(role==="viewer")return NAV_ITEMS.filter(item=>item.id!=="members" && item.id!=="inbox" && (!item.parent || search));
  return NAV_ITEMS.filter(item=>role ? item.id==="incidents" || item.id==="inbox" : demoTabs ? demoTabs.includes(item.id) : !item.parent || search);
}

function PageLink({item,current,badges,onTabChange,role}:NavigationProps & {item:NavItemConfig}) {
  const Icon=item.icon;
  return <button type="button" onMouseDown={e=>e.currentTarget.focus()} aria-current={item.id===current.id?"page":undefined} onClick={()=>onTabChange(item.id)}
    className="flex min-h-11 items-center gap-3 rounded-lg px-3 text-left text-sm font-medium text-slate-600 hover:bg-slate-100 aria-[current=page]:text-cyan-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:aria-[current=page]:text-cyan-300">
    <Icon className="size-4"/>
    {role && item.id==="incidents" ? role==="viewer"?"业务事件":"我的事件" : item.label}
    <NavBadge label={item.label} count={badges?.[item.id]}/>
  </button>;
}

function Navigation(props:NavigationProps) {
  const [query,setQuery]=useState("");
  const keyword=query.replace(/\s+/g,"").toLowerCase();
  const items=availableItems(props,!!keyword);
  const contains=(text:string)=>text.replace(/\s+/g,"").toLowerCase().includes(keyword);
  const named=items.filter(item=>contains(item.label)||(!item.parent&&contains(item.group)));
  const matches=named.length?named:items.filter(item=>contains(item.subtitle));
  const fullNav = !props.role || props.role === "viewer";
  return <nav aria-label="页面目录" className="flex min-h-0 flex-1 flex-col gap-3 px-3 py-4">
    {fullNav && <Input autoFocus type="search" aria-label="搜索菜单" placeholder="搜索页面或功能" leftIcon={<Search size={16}/>}
      value={query} onChange={event=>setQuery(event.target.value)}
      onKeyDown={event=>{
        if (event.key==="Enter" && !event.nativeEvent.isComposing && matches.length===1) {event.preventDefault();props.onTabChange(matches[0].id);}
        if (event.key==="Escape" && keyword) {event.preventDefault();setQuery("");}
      }}/>}
    <div className="min-h-0 overflow-y-auto overscroll-contain">
      {NAV_GROUPS.map(label=>{
        const group=matches.filter(item=>item.group===label);
        return group.length>0 && <div key={label}>
          {fullNav && <h3 className="px-3 pb-1 pt-3 text-xs text-slate-500 dark:text-slate-400">{label}</h3>}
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
  const fullNav = !props.role || props.role === "viewer";
  return <nav className="hidden h-full items-center gap-1 lg:flex xl:gap-3" aria-label="主导航">
    {!fullNav ? items.map(item=><PageLink key={item.id} item={item} {...props}/>) : NAV_GROUPS.map(label=>{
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
        {expanded && <div aria-label={label+"页面"} role="group" className={popup+(props.demoTabs?" max-h-[75dvh] overflow-y-auto":"")+(label==="系统设置"?" right-0 grid w-48":" left-0 grid w-48")}>
          {pages.map(item=><PageLink key={item.id} {...props} item={item} onTabChange={id=>{setOpen("");props.onTabChange(id);}}/>)}
        </div>}
      </div>;
    })}
  </nav>;
}

export function AppShell({
  activeTab,
  onTabChange,
  username, role, demoTabs, demoControls, backHome, onChangePassword,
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
      if ((role && role !== "viewer") || !(event.ctrlKey || event.metaKey) || event.key.toLowerCase()!=="k" || document.querySelector("dialog[open]")) return;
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
  const selectedNav = (!demoTabs && currentNav.parent && NAV_ITEMS.find(item=>item.id===currentNav.parent)) || currentNav;
  const main = useRef<HTMLElement>(null);
  const homeScroll = useRef(0);
  React.useLayoutEffect(()=>{
    const el=main.current;
    if (!el) return;
    if (!backHome && activeTab!=="health") homeScroll.current=0;
    el.scrollTop=activeTab==="health"?homeScroll.current:0;
  },[activeTab,backHome!==undefined]);

  const isWorkbenchTab =
    activeTab === "graph" || activeTab === "assets" || activeTab === "field-review" || activeTab === "facts" || activeTab === "attack-attempts" || activeTab === "attack-events" || activeTab === "behavior";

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
          {menuOpen && <Navigation demoTabs={demoTabs} current={selectedNav} role={role} badges={badges} onTabChange={selectTab} />}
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
          <TopNav demoTabs={demoTabs} current={selectedNav} role={role} badges={badges} onTabChange={selectTab}/>
          {demoControls ?? (demoTabs ? <span className="whitespace-nowrap rounded-md bg-cyan-500/10 px-2 py-1 text-xs text-cyan-800 dark:text-cyan-300" title="模拟数据 · 只读体验"><span className="hidden xl:inline">模拟数据 · </span>只读访客</span> : role === "viewer" && <span className="whitespace-nowrap rounded-md bg-amber-500/15 px-2 py-1 text-xs font-medium text-amber-800 dark:text-amber-300" title="只读账号 · 不可修改配置或执行操作">只读模式</span>)}
          <div className="ml-auto flex shrink-0 items-center gap-0.5 sm:gap-1.5">
            {(!role || role === "viewer") && <button type="button" aria-label="搜索菜单" aria-haspopup="dialog" title="搜索菜单 (Ctrl / ⌘ K)"
              className={utility+" hidden lg:inline-flex"} onClick={openMenu}><Search size={17}/></button>}
            {!role && (!demoTabs || demoTabs.includes("inbox")) && <button onClick={()=>selectTab("inbox")} title="我的通知"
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
              {account && <div className={popup+" right-0 w-56 p-1.5 text-sm"}>
                <div className="px-3 py-2.5">
                  <div className="truncate font-semibold text-slate-900 dark:text-slate-100" title={username}>{username}</div>
                  <div className="mt-1.5 flex items-center gap-1.5">
                    <span className={"inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium "+(role==="viewer"
                      ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                      : !role
                        ? "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300"
                        : "bg-slate-500/15 text-slate-700 dark:text-slate-300")}>
                      {roleLabel(role??"admin")}
                    </span>
                  </div>
                </div>
                <div className="my-1 border-t border-slate-200 dark:border-slate-800" />
                <div className="space-y-0.5">
                  {onChangePassword && <button type="button" onMouseDown={e=>e.currentTarget.focus()} onClick={()=>{setAccount(false);onChangePassword();}}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm text-slate-700 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 dark:hover:text-white">
                    <KeyRound size={15} className="shrink-0 text-slate-400"/><span>修改密码</span>
                  </button>}
                  <button type="button" onMouseDown={e=>e.currentTarget.focus()} onClick={handleLogout} disabled={loggingOut}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm text-slate-700 transition-colors hover:bg-rose-500/10 hover:text-rose-600 disabled:opacity-50 dark:text-slate-200 dark:hover:bg-rose-500/15 dark:hover:text-rose-400">
                    <LogOut size={15} className="shrink-0 text-slate-400"/><span>{loggingOut ? "正在退出…" : "退出登录"}</span>
                  </button>
                </div>
              </div>}
            </div>}
          </div>
        </header>
        {activeTab!=="health" && <div className="flex shrink-0 items-center gap-3 px-3 pt-3 sm:px-5">
          {backHome && <button onClick={backHome} className="flex items-center gap-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300">
            <ChevronRight className="rotate-180" size={14}/>返回工作台
          </button>}
          <h1 className="text-base font-semibold">{role && activeTab==="incidents"?role==="viewer"?"业务事件":"我的事件":activeTab==="graph"?currentNav.label:selectedNav.label}</h1>
        </div>}

        <main ref={main} onClickCapture={event=>{
            if (activeTab==="health") homeScroll.current=event.currentTarget.scrollTop;
          }}
          className={
            activeTab==="health" ? "min-h-0 w-full flex-1 overflow-y-auto" : isWorkbenchTab && (!role || role === "viewer")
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
