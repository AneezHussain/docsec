import { useEffect, useMemo, useRef, useState } from "react";
import { Database, Save, ScanSearch, Trash2 } from "lucide-react";
import { CVETable } from "./CVETable";
import { SeverityCards } from "./SeverityCards";
import type { ManualScanRequest, ManualScanState } from "../types";
import { computeCounts, latestScan } from "../utils/vulnerabilities";

type Props = Readonly<{
  state?: ManualScanState;
  isLoading: boolean;
  isError: boolean;
  selectedSeverities: string[];
  onSelectedSeveritiesChange: (values: string[]) => void;
  onRunScan: (payload: ManualScanRequest) => void;
  onSaveReport: (id: string) => void;
  onDeleteReport: (id: string) => void;
  scanPending: boolean;
  scanSucceeded: boolean;
  savePending: boolean;
  deletePending: boolean;
  actionError?: string | null;
}>;

export function ManualScanDashboard({
  state,
  isLoading,
  isError,
  selectedSeverities,
  onSelectedSeveritiesChange,
  onRunScan,
  onSaveReport,
  onDeleteReport,
  scanPending,
  scanSucceeded,
  savePending,
  deletePending,
  actionError,
}: Props) {
  const defaultSeverities = useMemo(() => ["CRITICAL", "HIGH", "MEDIUM", "LOW"], []);
  const nofixStatuses = useMemo(() => ["affected", "will_not_fix", "fix_deferred", "end_of_life"], []);
  const [image, setImage] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [authUrl, setAuthUrl] = useState("");
  const [selectedReportID, setSelectedReportID] = useState<string | null>(null);
  const [reportSearchQuery, setReportSearchQuery] = useState("");
  const [selectedStatuses, setSelectedStatuses] = useState<string[]>([]);
  const [scanElapsedSeconds, setScanElapsedSeconds] = useState(0);
  const [scanPhase, setScanPhase] = useState<"idle" | "running" | "completed">("idle");
  const scanStartedAtRef = useRef<number | null>(null);
  const scanTimerRef = useRef<number | null>(null);

  const reports = useMemo(() => {
    const items = [...(state?.savedReports ?? [])];
    if (state?.activeReport) {
      return [state.activeReport, ...items];
    }
    return items;
  }, [state]);

  const filteredReports = useMemo(() => {
    if (!reportSearchQuery.trim()) {
      return reports;
    }
    const query = reportSearchQuery.toLowerCase();
    return reports.filter((r) => r.image.toLowerCase().includes(query));
  }, [reports, reportSearchQuery]);

  useEffect(() => {
    if (reports.length === 0) {
      setSelectedReportID(null);
      return;
    }

    const exists = selectedReportID && reports.some((report) => report.id === selectedReportID);
    if (!exists) {
      setSelectedReportID(reports[0].id);
    }
  }, [reports, selectedReportID]);

  // Auto-select newly completed scans
  useEffect(() => {
    if (state?.activeReport) {
      setSelectedReportID(state.activeReport.id);
    }
  }, [state?.activeReport?.id]);

  useEffect(() => {
    if (scanPending) {
      scanStartedAtRef.current = Date.now();
      setScanPhase("running");
      setScanElapsedSeconds(0);

      const updateElapsedSeconds = () => {
        const startedAt = scanStartedAtRef.current;
        if (startedAt === null) {
          return;
        }

        const elapsedSeconds = Math.max(1, Math.floor((Date.now() - startedAt) / 1000));
        setScanElapsedSeconds(elapsedSeconds);
      };

      updateElapsedSeconds();
      scanTimerRef.current = globalThis.setInterval(updateElapsedSeconds, 1000);

      return () => {
        if (scanTimerRef.current !== null) {
          globalThis.clearInterval(scanTimerRef.current);
          scanTimerRef.current = null;
        }
      };
    }

    if (scanStartedAtRef.current !== null) {
      if (scanTimerRef.current !== null) {
        globalThis.clearInterval(scanTimerRef.current);
        scanTimerRef.current = null;
      }

      setScanPhase(scanSucceeded ? "completed" : "idle");
      if (!scanSucceeded) {
        setScanElapsedSeconds(0);
      }
      scanStartedAtRef.current = null;
    }
  }, [scanPending, scanSucceeded]);

  const scanStatusLabel = useMemo(() => {
    if (scanPhase === "running") {
      return `Scan running for ${scanElapsedSeconds}s`;
    }

    if (scanPhase === "completed") {
      return "Scan completed";
    }

    return null;
  }, [scanElapsedSeconds, scanPhase]);

  const selectedReport = useMemo(
    () => reports.find((report) => report.id === selectedReportID) ?? null,
    [reports, selectedReportID],
  );
  const rows = selectedReport?.vulnerabilities ?? [];
  const counts = useMemo(() => computeCounts(rows), [rows]);
  const latest = useMemo(() => latestScan(reports), [reports]);
  const activeCard = useMemo(() => {
    if (selectedStatuses.length === 1 && selectedStatuses[0] === "fixed") {
      return "FIXABLE";
    }

    if (selectedStatuses.length === nofixStatuses.length && nofixStatuses.every((status) => selectedStatuses.includes(status))) {
      return "NOFIX";
    }

    if (selectedStatuses.length === 0 && selectedSeverities.length === 1) {
      return selectedSeverities[0];
    }

    return null;
  }, [nofixStatuses, selectedSeverities, selectedStatuses]);

  const handleSeverityCardClick = (cardKey: string) => {
    if (cardKey === "FIXABLE") {
      const isActive = selectedStatuses.length === 1 && selectedStatuses[0] === "fixed";
      if (isActive) {
        setSelectedStatuses([]);
      } else {
        setSelectedStatuses(["fixed"]);
      }
      onSelectedSeveritiesChange(defaultSeverities);
      return;
    }

    if (cardKey === "NOFIX") {
      const isActive = selectedStatuses.length === nofixStatuses.length && nofixStatuses.every((status) => selectedStatuses.includes(status));
      if (isActive) {
        setSelectedStatuses([]);
      } else {
        setSelectedStatuses([...nofixStatuses]);
      }
      onSelectedSeveritiesChange(defaultSeverities);
      return;
    }

    setSelectedStatuses([]);
    onSelectedSeveritiesChange(
      selectedSeverities.length === 1 && selectedSeverities[0] === cardKey
        ? [...defaultSeverities]
        : [cardKey],
    );
  };

  function handleSubmit(event: { preventDefault: () => void }) {
    event.preventDefault();
    const trimmedImage = image.trim();
    if (!trimmedImage) {
      return;
    }

    onRunScan({
      image: trimmedImage,
      username: username.trim() || undefined,
      password: password || undefined,
      authUrl: authUrl.trim() || undefined,
    });
  }

  return (
    <>
      <header className="hero">
        <h2>Manual Scan Dashboard</h2>
        <p>
          Scan any image from a public or private registry without affecting Prometheus or the automated scan dashboard.
          Last manual update: {latest ? new Date(latest).toLocaleString() : "N/A"}
        </p>
      </header>

      <section className="manual-grid">
        <div className="panel manual-panel">
          <div className="manual-panel-header">
            <h3>Run Manual Scan</h3>
            <span className="manual-panel-caption">Unsaved scans stay temporary until you save them.</span>
          </div>

          <form className="manual-form" onSubmit={handleSubmit}>
            <label className="manual-field">
              <span>Image Reference</span>
              <input
                value={image}
                onChange={(event) => setImage(event.target.value)}
                placeholder="ghcr.io/org/image:tag or docker.io/library/nginx:latest"
              />
            </label>

            <div className="manual-auth-grid">
              <label className="manual-field">
                <span>Registry Username</span>
                <input
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  placeholder="Optional for private registries"
                />
              </label>

              <label className="manual-field">
                <span>Registry Password / Token</span>
                <input
                  type="password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder="Only used for this scan request"
                />
              </label>
            </div>

            <label className="manual-field">
              <span>Registry Auth URL</span>
              <input
                value={authUrl}
                onChange={(event) => setAuthUrl(event.target.value)}
                placeholder="Optional registry host override, e.g. ghcr.io"
              />
            </label>

            <div className="manual-actions-row">
              <button className="manual-primary-btn" type="submit" disabled={scanPending || image.trim() === ""}>
                <ScanSearch size={16} />
                {scanPending ? "Scanning..." : "Run Manual Scan"}
              </button>
              <button
                className="manual-secondary-btn"
                type="button"
                disabled={!selectedReport || selectedReport.saved || savePending}
                onClick={() => selectedReport && onSaveReport(selectedReport.id)}
              >
                <Save size={16} />
                {savePending ? "Saving..." : "Save Report"}
              </button>
              <button
                className="manual-danger-btn"
                type="button"
                disabled={!selectedReport || deletePending}
                onClick={() => selectedReport && onDeleteReport(selectedReport.id)}
              >
                <Trash2 size={16} />
                {deletePending ? "Deleting..." : "Delete Report"}
              </button>
              {scanStatusLabel ? (
                <span className={`manual-scan-status ${scanPhase}`} aria-live="polite">
                  {scanStatusLabel}
                </span>
              ) : null}
            </div>
          </form>

          {actionError ? <div className="manual-error">{actionError}</div> : null}
        </div>

        <div className="panel manual-panel">
          <div className="manual-panel-header">
            <h3>Available Reports</h3>
            <span className="manual-panel-caption">Saved reports persist on the backend volume.</span>
          </div>

          <input
            type="text"
            className="manual-report-search"
            placeholder="Search reports by image name..."
            value={reportSearchQuery}
            onChange={(e) => setReportSearchQuery(e.target.value)}
          />

          <div className="manual-report-grid">
            {filteredReports.length === 0 ? (
              <div className="manual-report-empty">
                {reportSearchQuery ? "No records found." : "No records yet."}
              </div>
            ) : (
              filteredReports.map((report) => {
                const reportCounts = computeCounts(report.vulnerabilities ?? []);
                const totalVulns = reportCounts.CRITICAL + reportCounts.HIGH + reportCounts.MEDIUM + reportCounts.LOW;
                return (
                  <button
                    key={report.id}
                    type="button"
                    className={`manual-report-card ${selectedReportID === report.id ? "active" : ""}`}
                    onClick={() => setSelectedReportID(report.id)}
                  >
                    <div className="manual-report-card-body">
                      <Database size={18} style={{ flexShrink: 0 }} />
                      <div className="manual-report-card-content">
                        <div className="manual-report-card-name">{report.image}</div>
                        <div className="manual-report-card-meta">
                          {report.saved ? "Saved" : "Unsaved"}
                        </div>
                      </div>
                    </div>
                    <div className="manual-report-card-counts">
                      <span>{totalVulns} CVE{totalVulns === 1 ? "" : "s"}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      </section>

      {isLoading ? <div className="panel empty">Loading manual scan state...</div> : null}
      {isError ? <div className="panel empty">Manual scan dashboard is unavailable right now.</div> : null}

      {selectedReport ? (
        <>
          <div className="panel manual-report-summary">
            <h3>{selectedReport.image}</h3>
            <p>
              Registry: {selectedReport.registry} | Status: {selectedReport.saved ? "Saved" : "Temporary"} | Scanned at: {new Date(selectedReport.scannedAt).toLocaleString()}
            </p>
          </div>

          <SeverityCards
            counts={counts}
            activeCard={activeCard}
            onCardClick={handleSeverityCardClick}
          />

          <CVETable
            rows={rows}
            isGlobal={false}
            selectedSeverities={selectedSeverities}
            onSelectedSeveritiesChange={onSelectedSeveritiesChange}
            selectedStatuses={selectedStatuses}
            onSelectedStatusesChange={setSelectedStatuses}
          />
        </>
      ) : (
        <div className="panel empty">Run a manual scan to inspect CVEs without affecting automated trend tracking.</div>
      )}
    </>
  );
}