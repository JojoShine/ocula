"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { ActiveScanTab } from "@/components/ActiveScanTab";
import { AppShell } from "@/components/AppShell";
import { AssetsTab } from "@/components/AssetsTab";
import { CollectorsTab } from "@/components/CollectorsTab";
import { FactsTab } from "@/components/FactsTab";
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
  const [username, setUsername] = useState("");

  const [activeTab, setActiveTab] = useState<NavTabId>("overview");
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
    if (!authenticated) return;
    try {
      const overview = await apiFetch<OverviewResponse>("/api/v1/overview");
      setBadges({
        facts: overview.kpi.openFactsTotal,
        assets: overview.kpi.shadowAssets,
      });
    } catch {
      // Ignore badge refresh errors
    }
  }, [authenticated]);

  useEffect(() => {
    if (authenticated) {
      void loadBadges();
    }
  }, [authenticated, refreshKey, activeTab, loadBadges]);

  const handleLoginSuccess = useCallback((loggedInUser: string) => {
    setUsername(loggedInUser);
    setAuthenticated(true);
    setActiveTab("overview");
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
      setActiveTab("overview");
      setFactNavigation({});
      setSelectedAssetId(undefined);
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
      setBadges({});
    }
  }, []);

  const handleSidebarTabChange = useCallback((tab: NavTabId) => {
    if (tab === "facts") setFactNavigation({});
    if (tab === "graph") {
      setGraphAssetId(undefined);
      setGraphDataType(undefined);
    }
    setActiveTab(tab);
  }, []);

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
      username={username}
      onLogout={handleLogout}
      badges={badges}
    >
      {activeTab === "overview" && (
        <OverviewTab
          key={`overview-${refreshKey}`}
          onSelectFact={(factId) => handleSelectFact(factId)}
          onNavigateTab={handleNavigateTab}
        />
      )}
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
      {activeTab === "scans" && (
        <ActiveScanTab
          key={`scans-${refreshKey}`}
          onNavigateTab={handleNavigateTab}
          onScanCompleted={handleDataImported}
        />
      )}
      {activeTab === "collectors" && (
        <CollectorsTab onDataImported={handleDataImported} />
      )}
    </AppShell>
  );
}
