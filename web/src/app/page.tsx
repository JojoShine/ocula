"use client";

import React, { useCallback, useEffect, useState } from "react";
import dynamic from "next/dynamic";
import { Loader2 } from "lucide-react";
import { WorkbenchScope } from "@/components/WorkbenchScope";
import { BusinessHealthTab } from "@/components/BusinessHealthTab";
import { AssetViews } from "@/components/AssetViews";
import { AppShell } from "@/components/AppShell";
import type { DeviceView } from "@/components/DevicesTab";
import { LoginView } from "@/components/LoginView";
import { OculaLogo } from "@/components/ui/OculaLogo";
import {
  apiFetch,
  setReadOnlySession,
  type AuthMeResponse,
  type NavTabId,
} from "@/lib/ui-types";
import { ReadOnlyProvider } from "@/lib/read-only";

function TabLoading() {
  return <p role="status" className="p-5 text-sm text-slate-500 dark:text-slate-400">正在加载页面…</p>;
}

const ActiveScanTab = dynamic(() => import("@/components/ActiveScanTab").then(m => m.ActiveScanTab), { loading: TabLoading });
const AlertsTab = dynamic(() => import("@/components/AlertsTab").then(m => m.AlertsTab), { loading: TabLoading });
const BusinessTab = dynamic(() => import("@/components/BusinessTab").then(m => m.BusinessTab), { loading: TabLoading });
const IncidentInbox = dynamic(() => import("@/components/IncidentTeam").then(m => m.IncidentInbox), { loading: TabLoading });
const MemberWorkspace = dynamic(()=>import("@/components/MemberWorkspace"),{loading:TabLoading});
const IncidentMembers = dynamic(() => import("@/components/IncidentTeam").then(m => m.IncidentMembers), { loading: TabLoading });
const IncidentsTab = dynamic(() => import("@/components/IncidentsTab").then(m => m.IncidentsTab), { loading: TabLoading });
const AssetsTab = dynamic(() => import("@/components/AssetsTab").then(m => m.AssetsTab), { loading: TabLoading });
const CollectorsTab = dynamic(() => import("@/components/CollectorsTab").then(m => m.CollectorsTab), { loading: TabLoading });
const IpGuardTab = dynamic(() => import("@/components/IpGuardTab"), { loading: TabLoading });
const ThirdPartyAlertsTab = dynamic(() => import("@/components/ExternalAlertsPanel").then(m => m.ThirdPartyAlertsTab), { loading: TabLoading });
const ReviewDesk = dynamic(() => import("@/components/ReviewDesk").then(m => m.ReviewDesk), { loading: TabLoading });
const DevicesTab = dynamic(() => import("@/components/DevicesTab").then(m => m.DevicesTab), { loading: TabLoading });
const MonitorsTab = dynamic(() => import("@/components/MonitorsTab").then(m => m.MonitorsTab), { loading: TabLoading });
const EastWestTab = dynamic(() => import("@/components/EastWestTab"), { loading: TabLoading });
const AnalysisWorkspace = dynamic(() => import("@/components/AnalysisWorkspace").then(m=>m.AnalysisWorkspace), { loading: TabLoading });
const AttackEventsTab = dynamic(() => import("@/components/AttackEventsTab").then(m => m.AttackEventsTab), { loading: TabLoading });
const GraphExplorerTab = dynamic(() => import("@/components/GraphExplorerTab"), { loading: TabLoading });

interface FactNavigation {
  reviewQuery?:string;
  reviewHost?:boolean;
  factId?: string;
  ruleCode?: string;
  focusFromGraph?: boolean;
  externalAlertId?:string;
}

export default function HomePage() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [role,setRole]=useState<string>();
  const [changingPassword,setChangingPassword]=useState(false);
  const [incidentId,setIncidentId]=useState("");
  const [username, setUsername] = useState("");

  const [activeTab, setActiveTab] = useState<NavTabId>("health");
  const [analysisKey,resetAnalysis]=useState(0);
  const [graphOrigin,setGraphOrigin]=useState<"facts"|"assets">("assets");
  const [fromHome, setFromHome] = useState(false);
  const [boardScope,setBoardScope]=useState({business:"",hours:""});
  const dashboard=activeTab==="health";
  const [unlinked, setUnlinked] = useState(false);
  const [fromBusiness, setFromBusiness] = useState(false);
  const [sessionAgent,setSessionAgent] = useState<string>();
  const [businessId, setBusinessId] = useState("");
  const [incidentScope, setIncidentScope] = useState<{id:string;name:string}>();
  const [monitorId, setMonitorId] = useState("");
  const [deviceView, setDeviceView] = useState<DeviceView>({});
  const [priorityView,setPriorityView]=useState(false);
  const [factNavigation, setFactNavigation] = useState<FactNavigation>({});
  const [selectedAssetId, setSelectedAssetId] = useState<string | undefined>(
    undefined
  );
  const [graphAssetId, setGraphAssetId] = useState<string | undefined>(
    undefined
  );
  const [graphDataType, setGraphDataType] = useState<string | undefined>(
    undefined
  );
  const [refreshKey, setRefreshKey] = useState(0);
  const [badges, setBadges] = useState<Partial<Record<NavTabId, number>>>({});

  const checkAuth = useCallback(async () => {
    setAuthLoading(true);
    try {
      const me = await apiFetch<AuthMeResponse>("/api/v1/auth/me");
      if (me.authenticated && me.username) {
        setAuthenticated(true);
        setUsername(me.username);
        setRole(me.role);
        if (me.role) setActiveTab(me.role==="viewer"||me.role==="reset"?"health":"incidents");
      } else {
        setAuthenticated(false);
        setUsername("");
      }
    } catch {
      setAuthenticated(false);
      setUsername("");
    } finally {
      setAuthLoading(false);
    }
  }, []);

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  useEffect(()=>{
    if (!authenticated) return;
    const open=()=>{
      const id=/^#incident=([a-zA-Z0-9_-]{1,100})$/.exec(window.location.hash)?.[1];
      if (!id) return;
      setIncidentScope(undefined);
      setIncidentId(id);
      setActiveTab("incidents");
      window.history.replaceState(window.history.state,"",window.location.pathname+window.location.search);
    };
    open();
    window.addEventListener("hashchange",open);
    return ()=>window.removeEventListener("hashchange",open);
  },[authenticated]);

  const viewingInbox = activeTab === "inbox";
  const updateUnread=useCallback((unread:number)=>setBadges(prev=>({...prev,inbox:unread})),[]);
  useEffect(()=>{
    if(!authenticated)return;
    if(role){
      const verify=async()=>{
        try{
          const me=await apiFetch<AuthMeResponse>("/api/v1/auth/me",{cache:"no-store"});
          if(!me.authenticated || me.username!==username || me.role!==role)window.location.reload();
        } catch {setAuthenticated(false);}
      };
      const timer=setInterval(verify,30000);
      window.addEventListener("focus",verify);
      return ()=>{clearInterval(timer);window.removeEventListener("focus",verify);};
    }
  },[authenticated,username,role]);
  useEffect(()=>{
    if (!authenticated || viewingInbox || role==="viewer" || role==="reset") return;
    const c=new AbortController();
    const load=async ()=>{
      try {
        const {unread}=await apiFetch<{unread:number}>("/api/v1/incidents/inbox?summary=1",{signal:c.signal});
        if (!c.signal.aborted) updateUnread(unread);
      } catch (e) {
        if (!c.signal.aborted && e instanceof Error && "status" in e && e.status===401) setAuthenticated(false);
      }
    };
    void load();
    const timer=setInterval(load,30000);
    return ()=>{c.abort();clearInterval(timer);};
  },[authenticated,viewingInbox,updateUnread,role]);

  const handleLoginSuccess = useCallback((loggedInUser: string,memberRole?:string) => {
    setRole(memberRole);
    setIncidentId("");
    setIncidentScope(undefined);
    setUsername(loggedInUser);
    setAuthenticated(true);
    setActiveTab(memberRole && memberRole!=="viewer" && memberRole!=="reset"?"incidents":"health");
    setBadges({});
    setRefreshKey((k) => k + 1);
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // Proceed with local logout even if network fails
    } finally {
      setAuthenticated(false);
      setUsername("");
      setActiveTab("health");
      setFromHome(false);
      setUnlinked(false);
      setFromBusiness(false);
      setBusinessId("");
      setIncidentScope(undefined);
      setMonitorId("");
      setDeviceView({});
      setFactNavigation({});
      setSelectedAssetId(undefined);
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
      setBadges({});
    }
  }, []);

  const isViewer = role === "viewer";
  useEffect(() => {
    setReadOnlySession(isViewer);
    return () => setReadOnlySession(false);
  }, [isViewer]);

  useEffect(() => {
    const restore = (event: PopStateEvent) => {
      const view = event.state?.oculaDeviceView;
      if (!view || !authenticated || (role && role !== "viewer")) return;
      resetAnalysis(i=>i+1);
      setActiveTab(view.tab==="overview"?"health":view.tab);
      setDeviceView(view.device);
    };
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, [authenticated,role]);

  const navigateDevice = useCallback((tab: NavTabId, device: DeviceView = {}) => {
    if (activeTab === "devices" || tab === "devices") {
      if (tab === activeTab && !device.id && !device.form) {
        if (deviceView.fromAlerts || deviceView.fromBusiness) { setDeviceView({}); return; }
        if (deviceView.id || deviceView.form) window.history.go(deviceView.id && deviceView.form ? -2 : -1);
        return;
      }
      const previous = { tab: activeTab, device: deviceView };
      window.history.replaceState({ ...window.history.state, oculaDeviceView: previous }, "");
      window.history.pushState({ oculaDeviceView: { tab, device } }, "");
    }
    setDeviceView(device);
    setActiveTab(tab);
  }, [activeTab, deviceView]);

  const handleSidebarTabChange = useCallback((tab: NavTabId) => {
    if(tab==="network"||tab==="behavior"||tab==="observations"||tab==="baselines")resetAnalysis(i=>i+1);
    setSessionAgent(undefined);
    setFromHome(false);
    setUnlinked(false);
    setFromBusiness(false);
    setSelectedAssetId(undefined);
    setBusinessId("");
    setIncidentId("");
    setIncidentScope(undefined);
    if (tab === "monitors") setMonitorId("");
    setPriorityView(false);
    if (tab === "facts") setFactNavigation({});
    if (tab === "graph") {
      setGraphOrigin("assets");
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
    }
    navigateDevice(tab);
  }, [navigateDevice]);

  function configureSessions(id?:string) {
    handleSidebarTabChange("agents");
    setSessionAgent(id);
  }

  const handleSelectFact = useCallback(
    (factId: string, options?: { focusFromGraph?: boolean; externalAlertId?:string }) => {
      setFactNavigation({
        factId,
        focusFromGraph: Boolean(options?.focusFromGraph),
        externalAlertId:options?.externalAlertId,
      });
      setActiveTab("facts");
    },
    []
  );

  const handleSelectAsset = useCallback((assetId: string) => {
    setSelectedAssetId(assetId);
    setActiveTab("assets");
  }, []);

  const handleInspectInGraph = useCallback(
    (context: { assetId?: string; dataType?: string }) => {
      setGraphOrigin(activeTab==="facts"?"facts":"assets");
      setGraphAssetId(context.assetId);
      setGraphDataType(context.dataType);
      setActiveTab("graph");
    },
    [activeTab]
  );

  const handleNavigateTab = useCallback(
    (
      tab: NavTabId,
      context?: { assetId?: string; dataType?: string; factId?: string; ruleCode?: string }
    ) => {
      if (tab === "facts") {
        setFactNavigation({ factId: context?.factId, ruleCode: context?.ruleCode });
      }
      if (tab === "graph") {
        setGraphOrigin("facts");
        setGraphAssetId(context?.assetId);
        setGraphDataType(context?.dataType);
      } else if (context?.assetId) {
        setSelectedAssetId(context.assetId);
      }
      setActiveTab(tab);
    },
    []
  );

  const handleDataImported = useCallback(() => {
    setRefreshKey((k) => k + 1);
  }, []);

  const openIncident=(id:string)=>{setIncidentScope(undefined);setIncidentId(id);setActiveTab("incidents");};
  if (authLoading) {
    return (
      <main className="flex min-h-screen flex-col items-center justify-center bg-slate-50 px-6 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
        <div className="flex flex-col items-center gap-4 rounded-2xl border border-slate-200 bg-white px-8 py-7 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <OculaLogo size={52} />
          <div className="flex items-center gap-2.5 text-sm font-medium text-slate-600 dark:text-slate-300">
            <Loader2 className="h-4 w-4 animate-spin text-cyan-600 dark:text-cyan-400" />
            <span>正在校验 Ocula 会话状态…</span>
          </div>
        </div>
      </main>
    );
  }

  if (!authenticated) {
    return <LoginView onLoginSuccess={handleLoginSuccess} />;
  }

  if(role && role !== "viewer")return <AppShell username={username} role={role} badges={badges} activeTab={activeTab} onLogout={handleLogout}
    onTabChange={tab=>{setIncidentId("");setActiveTab(tab);}}>
    {activeTab==="inbox" && role!=="reset" ? <IncidentInbox onUnread={updateUnread} onOpen={openIncident}/> :
      <MemberWorkspace key={activeTab+incidentId+username} role={role} tab={activeTab} initialId={incidentId}/>}
  </AppShell>;

  if (isViewer && changingPassword) {
    return <AppShell hidePageIntro username={username} role={role} badges={badges} activeTab={activeTab} onLogout={handleLogout}
      onTabChange={tab=>{setChangingPassword(false);handleSidebarTabChange(tab);}}>
      <MemberWorkspace key="viewer-password" role="reset" tab="health" />
      <div className="mt-2 text-center">
        <button type="button" className="text-xs text-cyan-700 hover:underline dark:text-cyan-300" onClick={()=>setChangingPassword(false)}>取消修改，返回控制台</button>
      </div>
    </AppShell>;
  }

  return (
    <ReadOnlyProvider value={isViewer}>
    <AppShell
      activeTab={activeTab}
      onTabChange={tab => { if (isViewer && (tab === "members" || tab === "inbox")) return; handleSidebarTabChange(tab); }}
      username={username} role={role}
      onLogout={handleLogout}
      onChangePassword={isViewer ? () => setChangingPassword(true) : undefined}
      badges={badges}
      backHome={fromHome && !dashboard ? ()=>handleSidebarTabChange("health") : undefined}
    >
      {(dashboard || fromHome) && <div hidden={!dashboard}>
        <WorkbenchScope scope={boardScope} change={setBoardScope}>
          {filters=><BusinessHealthTab scopeControls={filters} visible={dashboard} onFact={id=>{
            handleSelectFact(id,{focusFromGraph:true});
            setFromHome(true);
          }} onNavigateTab={(tab,priority)=>{
            handleSidebarTabChange(tab);
            setPriorityView(!!priority);
            setFromHome(true);
            setUnlinked(tab==="alerts");
          }} onTask={id=>{
            handleSidebarTabChange("incidents");
            setFromHome(true);
            setIncidentId(id);
          }} onIncidents={scope=>{
            handleSidebarTabChange("incidents");
            setFromHome(true);
            setIncidentScope(scope);
          }} onOpen={id=>{
            handleSidebarTabChange("businesses");
            setFromHome(true);
            setBusinessId(id);
          }} />}
        </WorkbenchScope>
      </div>}
      {activeTab==="members" && !role && <IncidentMembers/>}
      {activeTab==="inbox" && !role && <IncidentInbox onUnread={updateUnread} onOpen={id=>{setIncidentId(id);setActiveTab("incidents");}}/>}
      {activeTab === "incidents" && <IncidentsTab key={incidentScope?.id || incidentId} initialId={incidentId}
        initialScope={incidentScope} onAttempts={()=>handleSidebarTabChange("attack-attempts")} onFact={id=>handleSelectFact(id,{focusFromGraph:true})}/>}
      {(activeTab === "businesses" || activeTab === "topology") &&
        <BusinessTab key={refreshKey+"-"+businessId} initialScope={businessId} topology={activeTab==="topology"} switchView={setActiveTab}
          onIncidents={scope=>{
            setIncidentId("");setIncidentScope(scope);setActiveTab("incidents");
          }}
          onResource={(scope,key)=>{
            const [kind,id]=key.split(":");
            setFromBusiness(true);
            setBusinessId(scope);
            if (kind==="monitor") {setMonitorId(id);setActiveTab("monitors");}
            else navigateDevice("devices",{id:kind+"-"+id,fromBusiness:true});
          }}/>}
      {activeTab === "graph" && (
        <>
        <button className="mb-3 self-start text-sm text-cyan-700 dark:text-cyan-300" onClick={()=>{
          if(graphOrigin==="assets")setSelectedAssetId(graphAssetId);
          setActiveTab(graphOrigin);
        }}>← 返回{{assets:"API 资产",facts:"风险研判"}[graphOrigin]}</button>
        <GraphExplorerTab
          key={`graph-${graphAssetId ?? "all"}-${graphDataType ?? "all"}-${refreshKey}`}
          initialAssetId={graphAssetId}
          initialDataType={graphDataType}
          onSelectFact={(factId) => handleSelectFact(factId, { focusFromGraph: true })}
          onSelectAsset={handleSelectAsset}
        /></>
      )}
      {(activeTab === "assets" || activeTab === "field-review") && <>
        <div className="mb-4 shrink-0"><AssetViews section="API 资产" secondary={activeTab==="field-review"}
          onChange={review=>setActiveTab(review?"field-review":"assets")}/></div>
        <AssetsTab
          key={`assets-${selectedAssetId ?? "first"}-${refreshKey}`}
          reviewMode={activeTab==="field-review"}
          onReview={()=>setActiveTab("field-review")}
          initialAssetId={selectedAssetId}
          onInspectInGraph={(assetId) => handleInspectInGraph({ assetId })}
        />
      </>}
      {activeTab === "ip-guard" && <IpGuardTab/>}
      {activeTab === "external-alerts" && <ThirdPartyAlertsTab onFact={handleSelectFact}/>}
      {activeTab === "facts" && (
        <ReviewDesk go={handleSidebarTabChange} query={factNavigation.reviewQuery} hostView={factNavigation.reviewHost}
          key={`facts-${factNavigation.factId ?? "first"}-${factNavigation.ruleCode ?? ""}-${factNavigation.focusFromGraph ? "graph" : "default"}-${refreshKey}`}
          onNavigateTab={handleNavigateTab}
          onIncident={openIncident}
          initialConfirmed={priorityView && !factNavigation.factId && !factNavigation.ruleCode}
          initialFactId={factNavigation.factId}
          externalAlertId={factNavigation.externalAlertId}
          initialRuleCode={factNavigation.ruleCode}
          focusFromGraph={factNavigation.focusFromGraph}
          onInspectInGraph={context=>{setFactNavigation({factId:context.factId,focusFromGraph:true});handleInspectInGraph(context);}}
        />
      )}
      {activeTab === "monitors" && <MonitorsTab key={refreshKey+"-"+monitorId} initialId={monitorId}
        fromBusiness={fromBusiness} backToAlerts={()=>{setMonitorId("");setActiveTab(fromBusiness?"businesses":"alerts");}} />}
      {activeTab === "alerts" && <AlertsTab key={refreshKey+"-"+unlinked} unlinked={unlinked} onFact={handleSelectFact}
        onOpenFacts={()=>handleSidebarTabChange("facts")}
        onService={id=>{setFromBusiness(false);setMonitorId(id);setActiveTab("monitors");}}
        onDevice={id=>navigateDevice("devices",{id,fromAlerts:true})} />}
      {(activeTab==="network" || activeTab==="observations" || (activeTab==="devices" && !deviceView.id && !deviceView.form)) &&
        <div className="mb-4"><AssetViews section="主机设备" secondary={activeTab!=="devices"}
          onChange={network=>navigateDevice(network?"network":"devices")}/></div>}
      {activeTab === "devices" && <DevicesTab key={refreshKey} view={deviceView} navigate={navigateDevice} />}
      {activeTab==="east-west"&&<EastWestTab key={refreshKey} onConfigure={configureSessions}/>}
      {(activeTab==="network"||activeTab==="baselines"||activeTab==="observations"||activeTab==="behavior")&&
        <AnalysisWorkspace key={analysisKey+"-"+refreshKey} username={username} tab={activeTab} navigate={setActiveTab} onConfigure={configureSessions}
          onFact={handleSelectFact} onGuard={()=>handleSidebarTabChange("ip-guard")}/>}
      {(activeTab === "attack-events" || activeTab === "attack-attempts") &&
        <AttackEventsTab onReview={(reviewQuery,reviewHost)=>{handleSidebarTabChange("facts");setFactNavigation({reviewQuery,reviewHost});}} initialImpact={priorityView} initialView={activeTab === "attack-attempts" ? "attempts" : "records"}
          key={refreshKey + "-" + activeTab} onFact={handleSelectFact} onIncident={openIncident} onNavigateTab={handleSidebarTabChange}/>}
      {activeTab === "scans" && (
        <ActiveScanTab
          key={`scans-${refreshKey}`}
          onNavigateTab={handleNavigateTab}
          onScanCompleted={handleDataImported}
        />
      )}
      {activeTab==="agents" && <CollectorsTab key="agents" management sessionAgent={sessionAgent} onConfigure={setSessionAgent}/>}
      {(activeTab==="collectors"||activeTab==="engines") && (
        <CollectorsTab key={activeTab} engines={activeTab==="engines"} onAgents={()=>handleSidebarTabChange("agents")} onDataImported={handleDataImported} onAttacks={()=>handleSidebarTabChange("attack-events")} onFact={id=>handleSelectFact(id,{focusFromGraph:true})} />
      )}
    </AppShell>
    </ReadOnlyProvider>
  );
}
