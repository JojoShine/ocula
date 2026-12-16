"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { ActiveScanTab } from "@/components/ActiveScanTab";
import { AlertsTab } from "@/components/AlertsTab";
import { BusinessTab } from "@/components/BusinessTab";
import { BusinessHealthTab } from "@/components/BusinessHealthTab";
import { IncidentInbox, IncidentMembers } from "@/components/IncidentTeam";
import { IncidentsTab } from "@/components/IncidentsTab";
import { AppShell } from "@/components/AppShell";
import { AssetsTab } from "@/components/AssetsTab";
import { CollectorsTab } from "@/components/CollectorsTab";
import { FactsTab } from "@/components/FactsTab";
import { DevicesTab, type DeviceView } from "@/components/DevicesTab";
import { MonitorsTab } from "@/components/MonitorsTab";
import { NetworkTab } from "@/components/NetworkTab";
import { BehaviorTab } from "@/components/BehaviorTab";
import { AttackEventsTab } from "@/components/AttackEventsTab";
import GraphExplorerTab from "@/components/GraphExplorerTab";
import { LoginView } from "@/components/LoginView";
import { OverviewTab } from "@/components/OverviewTab";
import { OculaLogo } from "@/components/ui/OculaLogo";
import {
  apiFetch,
  type AuthMeResponse,
  type NavTabId,
  type OverviewResponse,
} from "@/lib/ui-types";

interface FactNavigation {
  factId?: string;
  ruleCode?: string;
  focusFromGraph?: boolean;
}

export default function HomePage() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [role,setRole]=useState<string>();
  const [incidentId,setIncidentId]=useState("");
  const [username, setUsername] = useState("");

  const [activeTab, setActiveTab] = useState<NavTabId>("health");
  const [businessId, setBusinessId] = useState("");
  const [incidentScope, setIncidentScope] = useState<{id:string;name:string}>();
  const [monitorId, setMonitorId] = useState("");
  const [deviceView, setDeviceView] = useState<DeviceView>({});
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
        if (me.role) setActiveTab("incidents");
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

  const loadBadges = useCallback(async () => {
    if (!authenticated || role) return;
    try {
      const overview = await apiFetch<OverviewResponse>("/api/v1/overview");
      setBadges(prev=>({...prev,
        facts: overview.kpi.openFactsTotal,
        assets: overview.kpi.shadowAssets,
      }));
    } catch {
      // Ignore badge refresh errors
    }
  }, [authenticated,role]);

  useEffect(() => {
    if (authenticated) {
      void loadBadges();
    }
  }, [authenticated, refreshKey, activeTab, loadBadges]);

  useEffect(()=>{
    if (!authenticated || role) return;
    const controller = new AbortController();
    const load = () => apiFetch<{hostCount:number;serviceCount:number;apiCount:number}>("/api/v1/alerts?summary=1",{signal:controller.signal})
      .then(({hostCount,serviceCount,apiCount})=>setBadges(prev=>({...prev,alerts:hostCount+serviceCount+apiCount})))
      .catch(()=>{ /* Keep the last known count. */ });
    void load();
    const timer = setInterval(load,30000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[authenticated,refreshKey,role]);

  useEffect(()=>{
    if (!authenticated) return;
    const c=new AbortController();
    const load=async ()=>{
      try {
        const {unread}=await apiFetch<{unread:number}>("/api/v1/incidents/inbox?summary=1",{signal:c.signal});
        if (!c.signal.aborted) setBadges(prev=>({...prev,inbox:unread}));
      } catch (e) {
        if (!c.signal.aborted && e instanceof Error && "status" in e && e.status===401) setAuthenticated(false);
      }
    };
    void load();
    const timer=setInterval(load,30000);
    return ()=>{c.abort();clearInterval(timer);};
  },[authenticated,activeTab]);

  const handleLoginSuccess = useCallback((loggedInUser: string,memberRole?:string) => {
    setRole(memberRole);
    setIncidentId("");
    setIncidentScope(undefined);
    setUsername(loggedInUser);
    setAuthenticated(true);
    setActiveTab(memberRole?"incidents":"health");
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
      setBusinessId("");
      setIncidentScope(undefined);
      setDeviceView({});
      setFactNavigation({});
      setSelectedAssetId(undefined);
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
      setBadges({});
    }
  }, []);

  useEffect(() => {
    const restore = (event: PopStateEvent) => {
      const view = event.state?.oculaDeviceView;
      if (!view || !authenticated || role) return;
      setActiveTab(view.tab);
      setDeviceView(view.device);
    };
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, [authenticated,role]);

  const navigateDevice = useCallback((tab: NavTabId, device: DeviceView = {}) => {
    if (activeTab === "devices" || tab === "devices") {
      if (tab === activeTab && !device.id && !device.form) {
        if (deviceView.fromAlerts) { setDeviceView({}); return; }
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
    setBusinessId("");
    setIncidentId("");
    setIncidentScope(undefined);
    if (tab === "monitors") setMonitorId("");
    if (tab === "facts") setFactNavigation({});
    if (tab === "graph") {
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
    }
    navigateDevice(tab);
  }, [navigateDevice]);

  const handleSelectFact = useCallback(
    (factId: string, options?: { focusFromGraph?: boolean }) => {
      setFactNavigation({
        factId,
        focusFromGraph: Boolean(options?.focusFromGraph),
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
      setGraphAssetId(context.assetId);
      setGraphDataType(context.dataType);
      setActiveTab("graph");
    },
    []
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

  return (
    <AppShell
      activeTab={activeTab}
      onTabChange={handleSidebarTabChange}
      username={username} role={role}
      onLogout={handleLogout}
      badges={badges}
    >
      {activeTab === "health" && <BusinessHealthTab onNavigateTab={handleSidebarTabChange} onIncidents={scope=>{
        setIncidentScope(scope);
        setActiveTab("incidents");
      }} onOpen={id=>{
        setBusinessId(id);
        setActiveTab("businesses");
      }} />}
      {activeTab==="members" && !role && <IncidentMembers/>}
      {activeTab==="inbox" && <IncidentInbox onOpen={id=>{setIncidentId(id);setActiveTab("incidents");}}/>}
      {activeTab === "incidents" && <IncidentsTab key={incidentScope?.id || incidentId} initialId={incidentId}
        initialScope={incidentScope} onFact={role?undefined:handleSelectFact}/>}
      {activeTab === "overview" && (
        <OverviewTab
          key={`overview-${refreshKey}`}
          onSelectFact={(factId) => handleSelectFact(factId)}
          onNavigateTab={handleNavigateTab}
        />
      )}
      {(activeTab === "businesses" || activeTab === "topology") &&
        <BusinessTab key={refreshKey} initialScope={businessId} topology={activeTab==="topology"} switchView={setActiveTab} />}
      {activeTab === "graph" && (
        <GraphExplorerTab
          key={`graph-${graphAssetId ?? "all"}-${graphDataType ?? "all"}-${refreshKey}`}
          initialAssetId={graphAssetId}
          initialDataType={graphDataType}
          onSelectFact={(factId) => handleSelectFact(factId, { focusFromGraph: true })}
          onSelectAsset={handleSelectAsset}
        />
      )}
      {activeTab === "assets" && (
        <AssetsTab
          key={`assets-${selectedAssetId ?? "first"}-${refreshKey}`}
          initialAssetId={selectedAssetId}
          onInspectInGraph={(assetId) => handleInspectInGraph({ assetId })}
        />
      )}
      {activeTab === "facts" && (
        <FactsTab
          key={`facts-${factNavigation.factId ?? "first"}-${factNavigation.ruleCode ?? ""}-${factNavigation.focusFromGraph ? "graph" : "default"}-${refreshKey}`}
          initialFactId={factNavigation.factId}
          initialRuleCode={factNavigation.ruleCode}
          focusFromGraph={factNavigation.focusFromGraph}
          onInspectInGraph={handleInspectInGraph}
        />
      )}
      {activeTab === "monitors" && <MonitorsTab key={refreshKey} initialId={monitorId}
        backToAlerts={()=>{setMonitorId("");setActiveTab("alerts");}} />}
      {activeTab === "alerts" && <AlertsTab key={refreshKey} onFact={handleSelectFact}
        onService={id=>{setMonitorId(id);setActiveTab("monitors");}}
        onDevice={id=>navigateDevice("devices",{id,fromAlerts:true})} />}
      {activeTab === "behavior" && <BehaviorTab key={refreshKey} onSelectFact={handleSelectFact} />}
      {activeTab === "devices" && <DevicesTab key={refreshKey} view={deviceView} navigate={navigateDevice} />}
      {activeTab === "network" && <NetworkTab key={refreshKey} />}
      {activeTab === "attack-events" && <AttackEventsTab key={refreshKey} />}
      {activeTab === "scans" && (
        <ActiveScanTab
          key={`scans-${refreshKey}`}
          onNavigateTab={handleNavigateTab}
          onScanCompleted={handleDataImported}
        />
      )}
      {activeTab==="agents" && !role && <CollectorsTab management/>}
      {activeTab === "collectors" && (
        <CollectorsTab onAgents={()=>setActiveTab("agents")} onDataImported={handleDataImported} />
      )}
    </AppShell>
  );
}
