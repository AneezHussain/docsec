import { useEffect, useMemo, useState } from "react";
import "./App.css";
import { api } from "./api/client";
import { ManualScanDashboard } from "./components/ManualScanDashboard";
import { SBOMDashboard } from "./components/SBOMDashboard";
import { Sidebar } from "./components/Sidebar";
import { CVETable } from "./components/CVETable";
import { SeverityCards } from "./components/SeverityCards";
import { TrendChart } from "./components/TrendChart";
import { ImageTrendChart } from "./components/ImageTrendChart";
import {
  useAllVulnerabilities,
  useCleanupUnsavedManualReportsMutation,
  useContainers,
  useDeleteManualReportMutation,
  useImageTrend,
  useManualScanState,
  useRunManualScanMutation,
  useSaveManualReportMutation,
  useSeverityTrend,
} from "./hooks/queries";
import type { TrendWindow } from "./hooks/queries";
import {
  aggregateVulnerabilities,
  computeCounts,
  deduplicateByVulnerabilityId,
  groupVulnerabilitiesByImage,
  latestScan,
  selectResult,
} from "./utils/vulnerabilities";
import { useAuth } from "./auth/AuthContext";
import { debugLog } from "./utils/debug";

type DashboardMode = "global" | "manual" | "image" | "sbom";

function resolveDefaultTrendWindow(): TrendWindow {
  const allowed = new Set<TrendWindow>(["1m", "10m", "1h", "24h", "1mo"]);
  const configured = String(import.meta.env.VITE_DEFAULT_TREND_WINDOW ?? "").trim();
  const candidates = configured.split(",").map((value) => value.trim()).filter(Boolean);

  for (const candidate of candidates) {
    if (allowed.has(candidate as TrendWindow)) {
      return candidate as TrendWindow;
    }
  }

  return "1mo";
}

export default function App() {
  const { logout } = useAuth();
  const defaultSeverities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const nofixStatuses = ["affected", "will_not_fix", "fix_deferred", "end_of_life"];
  const [dashboardMode, setDashboardMode] = useState<DashboardMode>("global");
  const [activeImage, setActiveImage] = useState<string | null>(null);
  const [trendWindow, setTrendWindow] = useState<TrendWindow>(resolveDefaultTrendWindow);
  const [sidebarExpanded, setSidebarExpanded] = useState(true);
  const [tableSeverities, setTableSeverities] = useState<string[]>(defaultSeverities);
  const [tableStatuses, setTableStatuses] = useState<string[]>([]);

  const containersQuery = useContainers();
  const vulnerabilitiesQuery = useAllVulnerabilities();
  const manualStateQuery = useManualScanState();
  const runManualScanMutation = useRunManualScanMutation();
  const saveManualReportMutation = useSaveManualReportMutation();
  const deleteManualReportMutation = useDeleteManualReportMutation();
  const cleanupUnsavedMutation = useCleanupUnsavedManualReportsMutation();

  const selectedAutomatedImage = dashboardMode === "image" ? activeImage : null;
  const isGlobalView = selectedAutomatedImage === null;
  const trendQuery = useSeverityTrend(selectedAutomatedImage, trendWindow);
  const imageTrendQuery = useImageTrend(trendWindow);

  const data = vulnerabilitiesQuery.data ?? [];
  const selected = useMemo(() => selectResult(data, selectedAutomatedImage), [data, selectedAutomatedImage]);
  const globalRows = useMemo(() => aggregateVulnerabilities(data), [data]);
  const groupedGlobalRows = useMemo(() => groupVulnerabilitiesByImage(data), [data]);
  const rows = useMemo(() => {
    if (selectedAutomatedImage) {
      return selected?.vulnerabilities ?? [];
    }
    return globalRows;
  }, [globalRows, selected, selectedAutomatedImage]);
  const rowsForCards = useMemo(() => {
    if (selectedAutomatedImage) {
      return rows;
    }
    return deduplicateByVulnerabilityId(globalRows);
  }, [globalRows, rows, selectedAutomatedImage]);
  const counts = useMemo(() => computeCounts(rowsForCards), [rowsForCards]);
  const containerRunningByImage = useMemo(() => {
    const map: Record<string, boolean> = {};
    for (const container of containersQuery.data ?? []) {
      map[container.image] = container.running;
    }
    return map;
  }, [containersQuery.data]);
  const latestScannedAt = useMemo(() => latestScan(data), [data]);
  const hasUnsavedManual = Boolean(manualStateQuery.data?.activeReport && !manualStateQuery.data.activeReport.saved);
  const manualActionError = runManualScanMutation.error?.message
    || saveManualReportMutation.error?.message
    || deleteManualReportMutation.error?.message
    || cleanupUnsavedMutation.error?.message
    || null;

  useEffect(() => {
    debugLog("app", "dashboard updated", {
      dashboardMode,
      activeImage,
      selectedImage: selectedAutomatedImage,
      containers: containersQuery.data?.length ?? 0,
      scanResults: data.length,
      globalRows: globalRows.length,
      groupedRows: groupedGlobalRows.length,
      trendWindow,
    });
  }, [
    activeImage,
    containersQuery.data?.length,
    dashboardMode,
    data.length,
    globalRows.length,
    groupedGlobalRows.length,
    selectedAutomatedImage,
    trendWindow,
  ]);

  useEffect(() => {
    if (!hasUnsavedManual) {
      return undefined;
    }

    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };

    const handlePageHide = () => {
      const cleanupUrl = `${api.defaults.baseURL ?? ""}/api/manual-scans/cleanup-unsaved`;
      const payload = new Blob(["{}"], { type: "application/json" });
      navigator.sendBeacon(cleanupUrl, payload);
    };

    globalThis.addEventListener("beforeunload", handleBeforeUnload);
    globalThis.addEventListener("pagehide", handlePageHide);

    return () => {
      globalThis.removeEventListener("beforeunload", handleBeforeUnload);
      globalThis.removeEventListener("pagehide", handlePageHide);
    };
  }, [hasUnsavedManual]);

  async function navigateTo(mode: DashboardMode, image: string | null = null) {
    debugLog("nav", "navigate requested", {
      fromMode: dashboardMode,
      toMode: mode,
      nextImage: image,
      hasUnsavedManual,
    });

    if (dashboardMode === "manual" && mode !== "manual" && hasUnsavedManual) {
      const confirmed = globalThis.confirm("You have an unsaved manual scan report. Leave this dashboard and delete it?");
      if (!confirmed) {
        debugLog("nav", "navigate cancelled by user", { fromMode: dashboardMode, toMode: mode });
        return;
      }

      try {
        await cleanupUnsavedMutation.mutateAsync();
      } catch {
        debugLog("nav", "navigate blocked by cleanup error", { fromMode: dashboardMode, toMode: mode });
        globalThis.alert("Failed to clear the unsaved manual report. Please try again.");
        return;
      }
    }

    setDashboardMode(mode);
    setActiveImage(mode === "image" ? image : null);
    setTableSeverities(defaultSeverities);
    setTableStatuses([]);

    debugLog("nav", "navigate state set", {
      toMode: mode,
      toImage: mode === "image" ? image : null,
    });
  }

  const activeCard = useMemo(() => {
    if (tableStatuses.length === 1 && tableStatuses[0] === "fixed") {
      return "FIXABLE";
    }

    if (tableStatuses.length === nofixStatuses.length && nofixStatuses.every((status) => tableStatuses.includes(status))) {
      return "NOFIX";
    }

    if (tableStatuses.length === 0 && tableSeverities.length === 1) {
      return tableSeverities[0];
    }

    return null;
  }, [nofixStatuses, tableSeverities, tableStatuses]);

  const handleSeverityCardClick = (cardKey: string) => {
    if (cardKey === "FIXABLE") {
      const isActive = tableStatuses.length === 1 && tableStatuses[0] === "fixed";
      if (isActive) {
        setTableStatuses([]);
      } else {
        setTableStatuses(["fixed"]);
      }
      setTableSeverities(defaultSeverities);
      return;
    }

    if (cardKey === "NOFIX") {
      const isActive = tableStatuses.length === nofixStatuses.length && nofixStatuses.every((status) => tableStatuses.includes(status));
      if (isActive) {
        setTableStatuses([]);
      } else {
        setTableStatuses([...nofixStatuses]);
      }
      setTableSeverities(defaultSeverities);
      return;
    }

    setTableStatuses([]);
    setTableSeverities((prev) =>
      prev.length === 1 && prev[0] === cardKey ? [...defaultSeverities] : [cardKey],
    );
  };

  const renderAutomatedDashboard = () => (
    <>
      <header className="hero">
        <h2>{selectedAutomatedImage ? `Container: ${selectedAutomatedImage}` : "Global Security Dashboard"}</h2>
        <p>
          Track vulnerabilities across your Docker images with fully automated Trivy scans at fixed intervals.
          Last update: {(selected?.scannedAt ?? latestScannedAt) ? new Date((selected?.scannedAt ?? latestScannedAt) as string).toLocaleString() : "N/A"}
        </p>
      </header>

      <SeverityCards
        counts={counts}
        activeCard={activeCard}
        onCardClick={handleSeverityCardClick}
      />

      {selectedAutomatedImage ? (
        <TrendChart
          data={trendQuery.data}
          isLoading={trendQuery.isLoading}
          isError={trendQuery.isError}
          window={trendWindow}
          onWindowChange={setTrendWindow}
        />
      ) : (
        <div className="charts-grid">
          <TrendChart
            data={trendQuery.data}
            isLoading={trendQuery.isLoading}
            isError={trendQuery.isError}
            window={trendWindow}
            onWindowChange={setTrendWindow}
          />
          <ImageTrendChart
            data={imageTrendQuery.data}
            isLoading={imageTrendQuery.isLoading}
            isError={imageTrendQuery.isError}
            window={trendWindow}
            onWindowChange={setTrendWindow}
          />
        </div>
      )}

      <CVETable
        rows={rows}
        groupedRows={isGlobalView ? groupedGlobalRows : undefined}
        isGlobal={isGlobalView}
        selectedSeverities={tableSeverities}
        onSelectedSeveritiesChange={setTableSeverities}
        selectedStatuses={tableStatuses}
        onSelectedStatusesChange={setTableStatuses}
        containerRunningByImage={containerRunningByImage}
      />
    </>
  );

  const renderMainContent = () => {
    if (dashboardMode === "manual") {
      return (
        <ManualScanDashboard
          state={manualStateQuery.data}
          isLoading={manualStateQuery.isLoading}
          isError={manualStateQuery.isError}
          selectedSeverities={tableSeverities}
          onSelectedSeveritiesChange={setTableSeverities}
          onRunScan={(payload) => {
            runManualScanMutation.mutate(payload);
          }}
          onSaveReport={(id) => saveManualReportMutation.mutate(id)}
          onDeleteReport={(id) => deleteManualReportMutation.mutate(id)}
          scanPending={runManualScanMutation.isPending}
          scanSucceeded={runManualScanMutation.isSuccess}
          savePending={saveManualReportMutation.isPending}
          deletePending={deleteManualReportMutation.isPending}
          actionError={manualActionError}
        />
      );
    }

    if (dashboardMode === "sbom") {
      return <SBOMDashboard />;
    }

    return renderAutomatedDashboard();
  };

  return (
    <div className={`app-shell ${sidebarExpanded ? "sidebar-expanded" : "sidebar-collapsed"}`}>
      <Sidebar
        containers={containersQuery.data ?? []}
        dashboardMode={dashboardMode}
        activeImage={activeImage}
        onSelectGlobal={() => {
          void navigateTo("global");
        }}
        onSelectManual={() => {
          void navigateTo("manual");
        }}
        onSelectSBOM={() => {
          void navigateTo("sbom");
        }}
        onSelectImage={(image) => {
          void navigateTo("image", image);
        }}
        isExpanded={sidebarExpanded}
        onToggleExpand={() => setSidebarExpanded(!sidebarExpanded)}
        userName="Admin"
        onSignOut={logout}
      />

      <main className="main-content">
        {renderMainContent()}
      </main>
    </div>
  );
}