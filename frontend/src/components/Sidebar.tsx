import { useEffect, useRef, useState } from "react";
import { Boxes, Shield, Search, ChevronLeft, ScanSearch, Box, Database, Play, Square, UserRound, LogOut } from "lucide-react";
import type { ContainerItem } from "../types";

type Props = {
  containers: ContainerItem[];
  dashboardMode: "global" | "manual" | "image" | "sbom";
  activeImage: string | null;
  onSelectGlobal: () => void;
  onSelectManual: () => void;
  onSelectSBOM: () => void;
  onSelectImage: (image: string) => void;
  isExpanded: boolean;
  onToggleExpand: () => void;
  userName: string;
  onSignOut: () => void;
};

export function Sidebar({ containers, dashboardMode, activeImage, onSelectGlobal, onSelectManual, onSelectSBOM, onSelectImage, isExpanded, onToggleExpand, userName, onSignOut }: Readonly<Props>) {
  const [searchTerm, setSearchTerm] = useState("");
  const [focusSearchOnExpand, setFocusSearchOnExpand] = useState(false);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const filtered = containers.filter(
    (c) =>
      (c.name || c.id.slice(0, 12)).toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.image.toLowerCase().includes(searchTerm.toLowerCase())
  );

  useEffect(() => {
    if (!isExpanded || !focusSearchOnExpand) {
      return;
    }

    searchInputRef.current?.focus();
    setFocusSearchOnExpand(false);
  }, [focusSearchOnExpand, isExpanded]);

  const handleCollapsedContainersClick = () => {
    setFocusSearchOnExpand(true);
    onToggleExpand();
  };

  return (
    <aside className={`sidebar ${isExpanded ? "expanded" : "collapsed"}`}>
      <div className="sidebar-header">
        {isExpanded ? (
          <>
            <div className="brand">
              <Shield size={20} />
              <h1>Docsec</h1>
            </div>
            <button className="toggle-btn" onClick={onToggleExpand} title={isExpanded ? "Collapse" : "Expand"}>
              <ChevronLeft size={18} style={{ transform: "rotate(0deg)", transition: "transform 0.2s" }} />
            </button>
          </>
        ) : (
          <>
            <button className="toggle-btn" onClick={onToggleExpand} title={isExpanded ? "Collapse" : "Expand"}>
              <ChevronLeft size={18} style={{ transform: "rotate(180deg)", transition: "transform 0.2s" }} />
            </button>
            <div className="logo-btn" title="Docsec">
              <Shield size={20} />
            </div>
          </>
        )}
      </div>

      <button
        className={`container-item ${dashboardMode === "global" ? "active" : ""}`}
        onClick={onSelectGlobal}
        title="Global Dashboard"
      >
        <Boxes size={18} />
        {isExpanded && <span>Global Dashboard</span>}
      </button>

      <button
        className={`container-item ${dashboardMode === "manual" ? "active" : ""}`}
        onClick={onSelectManual}
        title="Manual Scan Dashboard"
      >
        <ScanSearch size={18} />
        {isExpanded && <span>Manual Scan</span>}
      </button>

      <button
        className={`container-item ${dashboardMode === "sbom" ? "active" : ""}`}
        onClick={onSelectSBOM}
        title="SBOM Dashboard"
      >
        <Database size={18} />
        {isExpanded && <span>SBOM</span>}
      </button>

      {isExpanded && (
        <div className="search-container">
          <div className="search-wrapper">
            <Search size={16} className="search-icon" />
            <input
              ref={searchInputRef}
              type="text"
              placeholder="Search containers..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="search-input"
            />
          </div>
        </div>
      )}

      <section className="container-group">
        {isExpanded ? (
          <>
            {filtered.length === 0 && searchTerm && (
              <p style={{ padding: "8px 12px", fontSize: "12px", color: "#777" }}>No containers found</p>
            )}
            {filtered.map((c) => (
              <button
                key={c.id}
                className={`container-item container-card ${dashboardMode === "image" && activeImage === c.image ? "active" : ""}`}
                onClick={() => onSelectImage(c.image)}
                title={`Image: ${c.image}`}
              >
                <span className="container-card-left">
                  <Box size={15} className="container-card-icon" />
                  <span className="container-card-text">
                    <span className="container-name">{c.name || c.id.slice(0, 12)}</span>
                    <span className="container-image">{c.image}</span>
                  </span>
                </span>
                <span
                  className={`container-card-status ${c.running ? "running" : "stopped"}`}
                  title={c.running ? "Running" : "Stopped"}
                >
                  {c.running ? <Play size={11} /> : <Square size={10} />}
                </span>
              </button>
            ))}
          </>
        ) : (
          <button
            className="container-item container-shortcut-btn"
            onClick={handleCollapsedContainersClick}
            title="Open containers"
          >
            <Box size={16} />
          </button>
        )}
      </section>

      <section className="sidebar-account-section">
        <div className="sidebar-account-card" title={`Account: ${userName}`}>
          <UserRound size={16} />
          {isExpanded ? (
            <div className="sidebar-account-copy">
              <span className="sidebar-account-label">Account</span>
              <strong>{userName}</strong>
            </div>
          ) : null}
        </div>
        <button
          type="button"
          className="container-item sidebar-signout-btn"
          onClick={onSignOut}
          title="Sign out"
        >
          <LogOut size={16} />
          {isExpanded ? <span>Sign out</span> : null}
        </button>
      </section>
    </aside>
  );
}
