import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from "react";
import {
  type CellContext,
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { Search } from "lucide-react";
import type { ImageVulnerabilityGroup, Vulnerability } from "../types";

type Props = Readonly<{
  rows: Vulnerability[];
  groupedRows?: ImageVulnerabilityGroup[];
  isGlobal?: boolean;
  selectedSeverities?: string[];
  onSelectedSeveritiesChange?: (values: string[]) => void;
  selectedStatuses?: string[];
  onSelectedStatusesChange?: (values: string[]) => void;
  containerRunningByImage?: Record<string, boolean>;
}>;

type SeverityKey = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

type CvssRangeOption = {
  key: string;
  label: string;
  min?: number;
  max?: number;
  includeUnknown?: boolean;
};

const SEVERITY_OPTIONS: SeverityKey[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const STATUS_OPTIONS = ["fixed", "affected", "will_not_fix", "fix_deferred", "end_of_life"];
const CVSS_RANGE_OPTIONS: CvssRangeOption[] = [
  { key: "critical", label: "Critical (9.0-10.0)", min: 9, max: 10 },
  { key: "high", label: "High (7.0-8.9)", min: 7, max: 8.9 },
  { key: "medium", label: "Medium (4.0-6.9)", min: 4, max: 6.9 },
  { key: "low", label: "Low (0.1-3.9)", min: 0.1, max: 3.9 },
  { key: "unknown", label: "Unknown (-)", includeUnknown: true },
];

type CategoryView = {
  image: string;
  totalCount: number;
  visibleRows: Vulnerability[];
  severityCounts: Record<SeverityKey, number>;
  containerRunning?: boolean;
};

type GlobalCardsSectionProps = {
  pagedGrouped: CategoryView[];
  expandedCards: Record<string, boolean>;
  selectedSeverities: string[];
  severityOptions: SeverityKey[];
  cardPagination: Record<string, number>;
  groupedSerialOffsets: Record<string, number>;
  setExpandedCards: Dispatch<SetStateAction<Record<string, boolean>>>;
  setCardPagination: Dispatch<SetStateAction<Record<string, number>>>;
};

type InlinePaginationProps = Readonly<{
  pagination: { pageIndex: number; pageSize: number };
  pageCount: number;
  onPrev: () => void;
  onNext: () => void;
  canPrev: boolean;
  canNext: boolean;
}>;

function renderCveCell(ctx: CellContext<Vulnerability, unknown>) {
  const cveId = ctx.getValue<string>() || "";
  const year = cveId.split("-")[1] || "";

  return (
    <a
      href={`https://avd.aquasec.com/nvd/${year}/${cveId.toLowerCase()}/`}
      target="_blank"
      rel="noopener noreferrer"
      style={{ color: "#0ea5e9", textDecoration: "none", fontWeight: "bold" }}
    >
      {cveId}
    </a>
  );
}

function renderPackageCell(ctx: CellContext<Vulnerability, unknown>) {
  const packages = ctx.row.original.PkgNames;
  if (packages && packages.length > 0) {
    return packages.join(", ");
  }
  return ctx.getValue<string>() || "-";
}

function renderSeverityCell(ctx: CellContext<Vulnerability, unknown>) {
  const severity = (ctx.getValue<string>() || "UNKNOWN").toUpperCase();
  return <span className={`filter-pill severity-${severity.toLowerCase()} severity-cell-pill`}>{severity}</span>;
}

function renderFixedVersionCell(ctx: CellContext<Vulnerability, unknown>) {
  const status = ctx.row.original.Status?.toLowerCase() || "";
  if (status === "affected") {
    return "N/A";
  }
  return ctx.getValue<string>() || "-";
}

function renderCvssCell(ctx: CellContext<Vulnerability, unknown>) {
  return formatCvssScore(ctx.row.original.CVSSScore);
}

function getRuntimeMeta(containerRunning?: boolean): { runtimeClass: "running" | "stopped" | "unknown"; runtimeLabel: string } {
  if (containerRunning === true) {
    return { runtimeClass: "running", runtimeLabel: "Running" };
  }
  if (containerRunning === false) {
    return { runtimeClass: "stopped", runtimeLabel: "Stopped" };
  }
  return { runtimeClass: "unknown", runtimeLabel: "Unknown" };
}

function getSeveritySummary(selectedSeverities: string[]): string {
  if (selectedSeverities.length === 0) {
    return "";
  }
  return `(${selectedSeverities.length})`;
}

function getSelectedCountSummary(values: string[]): string {
  if (values.length === 0) {
    return "";
  }
  return `(${values.length})`;
}

function createExpandedMap(groups: CategoryView[]): Record<string, boolean> {
  const next: Record<string, boolean> = {};
  for (const group of groups) {
    next[group.image] = true;
  }
  return next;
}

function InlinePagination({ pagination, pageCount, onPrev, onNext, canPrev, canNext }: InlinePaginationProps) {
  return (
    <div className="inline-pagination">
      <span className="page-info">Page {pagination.pageIndex + 1} of {pageCount}</span>
      <div className="page-actions">
        <button onClick={onPrev} disabled={!canPrev}>
          Prev
        </button>
        <button onClick={onNext} disabled={!canNext}>
          Next
        </button>
      </div>
    </div>
  );
}

function GlobalCardsSection({
  pagedGrouped,
  expandedCards,
  selectedSeverities,
  severityOptions,
  cardPagination,
  groupedSerialOffsets,
  setExpandedCards,
  setCardPagination,
}: Readonly<GlobalCardsSectionProps>) {
  return (
    <div className="category-cards-wrap">
      {pagedGrouped.length === 0 ? (
        <div className="table-empty-cell">No records yet.</div>
      ) : (
        pagedGrouped.map((group) => {
          const isExpanded = Boolean(expandedCards[group.image]);
          const visibleSeverities = selectedSeverities.length > 0 ? selectedSeverities : severityOptions;
          const { runtimeClass, runtimeLabel } = getRuntimeMeta(group.containerRunning);
          const cardPageSize = 10;
          const currentCardPage = cardPagination[group.image] ?? 0;
          const totalCardPages = Math.max(Math.ceil(group.visibleRows.length / cardPageSize), 1);
          const safeCardPage = Math.min(currentCardPage, totalCardPages - 1);
          const cardStart = safeCardPage * cardPageSize;
          const cardRows = group.visibleRows.slice(cardStart, cardStart + cardPageSize);

          return (
            <article key={group.image} className="category-card">
              <button
                type="button"
                className="category-card-header"
                aria-expanded={isExpanded}
                onClick={() => {
                  setExpandedCards((prev) => ({
                    ...prev,
                    [group.image]: !prev[group.image],
                  }));
                }}
              >
                <span className={`category-caret ${isExpanded ? "open" : ""}`}>▸</span>
                <div className="category-header-main">
                  <div className="category-main">
                    <span className="category-image" title={group.image}>{group.image}</span>
                    <div className="category-severity-pills">
                      <span className="category-total-pill">Total {group.totalCount}</span>
                      {visibleSeverities.map((severity) => (
                        <span key={`${group.image}-${severity}`} className={`category-severity-pill severity-${severity.toLowerCase()}`}>
                          {severity}: {group.severityCounts[severity as SeverityKey] || 0}
                        </span>
                      ))}
                    </div>
                  </div>
                  <span className={`category-runtime-pill ${runtimeClass}`}>{runtimeLabel}</span>
                </div>
              </button>

              {isExpanded ? (
                <div className="category-expanded">
                  <table className="category-inner-table">
                    <thead>
                      <tr>
                        <th className="sno-col">S.No</th>
                        <th className="cve-col">CVE</th>
                        <th>Package</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>CVSS</th>
                        <th>Installed</th>
                        <th>Fixed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cardRows.map((row, idx) => {
                        const year = row.VulnerabilityID?.split("-")[1] || "";
                        const packages = row.PkgNames && row.PkgNames.length > 0 ? row.PkgNames.join(", ") : row.PkgName;
                        const severity = (row.Severity || "UNKNOWN").toUpperCase();
                        const fixed = (row.Status || "").toLowerCase() === "affected" ? "N/A" : row.FixedVersion || "-";

                        return (
                          <tr key={`${group.image}-${row.VulnerabilityID}-${cardStart + idx}`}>
                            <td className="sno-col">{(groupedSerialOffsets[group.image] ?? 0) + cardStart + idx + 1}</td>
                            <td className="cve-col">
                              <a
                                href={`https://avd.aquasec.com/nvd/${year}/${(row.VulnerabilityID || "").toLowerCase()}/`}
                                target="_blank"
                                rel="noopener noreferrer"
                                style={{ color: "#0ea5e9", textDecoration: "none", fontWeight: "bold" }}
                              >
                                {row.VulnerabilityID}
                              </a>
                            </td>
                            <td>{packages || "-"}</td>
                            <td>
                              <span className={`filter-pill severity-${severity.toLowerCase()} severity-cell-pill`}>{severity}</span>
                            </td>
                            <td>{row.Status || "-"}</td>
                            <td>{formatCvssScore(row.CVSSScore)}</td>
                            <td>{row.InstalledVersion || "-"}</td>
                            <td>{fixed}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>

                  <div className="category-inner-pagination">
                    <div className="category-inner-page-info">
                      Records {group.visibleRows.length === 0 ? 0 : cardStart + 1}-{Math.min(cardStart + cardPageSize, group.visibleRows.length)} of {group.visibleRows.length}
                    </div>
                    <div className="category-inner-page-actions">
                      <button
                        type="button"
                        onClick={() => {
                          setCardPagination((prev) => ({
                            ...prev,
                            [group.image]: Math.max((prev[group.image] ?? 0) - 1, 0),
                          }));
                        }}
                        disabled={safeCardPage <= 0}
                      >
                        Prev
                      </button>
                      <span>Page {safeCardPage + 1} / {totalCardPages}</span>
                      <button
                        type="button"
                        onClick={() => {
                          setCardPagination((prev) => ({
                            ...prev,
                            [group.image]: Math.min((prev[group.image] ?? 0) + 1, totalCardPages - 1),
                          }));
                        }}
                        disabled={safeCardPage >= totalCardPages - 1}
                      >
                        Next
                      </button>
                    </div>
                  </div>
                </div>
              ) : null}
            </article>
          );
        })
      )}
    </div>
  );
}

export function CVETable({
  rows,
  groupedRows,
  isGlobal,
  selectedSeverities: selectedSeveritiesProp,
  onSelectedSeveritiesChange,
  selectedStatuses: selectedStatusesProp,
  onSelectedStatusesChange,
  containerRunningByImage,
}: Props) {
  const [globalFilter, setGlobalFilter] = useState("");
  const [selectedSeveritiesLocal, setSelectedSeveritiesLocal] = useState<string[]>(SEVERITY_OPTIONS);
  const [selectedStatusesLocal, setSelectedStatusesLocal] = useState<string[]>([]);
  const [selectedCvssRangesLocal, setSelectedCvssRangesLocal] = useState<string[]>([]);
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 10 });
  const [expandedCards, setExpandedCards] = useState<Record<string, boolean>>({});
  const [cardPagination, setCardPagination] = useState<Record<string, number>>({});

  const selectedSeverities = selectedSeveritiesProp ?? selectedSeveritiesLocal;
  const setSelectedSeverities = onSelectedSeveritiesChange ?? setSelectedSeveritiesLocal;
  const selectedStatuses = selectedStatusesProp ?? selectedStatusesLocal;
  const setSelectedStatuses = onSelectedStatusesChange ?? setSelectedStatusesLocal;
  const selectedCvssRanges = selectedCvssRangesLocal;
  const setSelectedCvssRanges = setSelectedCvssRangesLocal;

  const severityDropdownRef = useRef<HTMLDetailsElement | null>(null);
  const statusDropdownRef = useRef<HTMLDetailsElement | null>(null);
  const cvssDropdownRef = useRef<HTMLDetailsElement | null>(null);

  const deferredGlobalFilter = useDeferredValue(globalFilter);
  const normalizedSearch = deferredGlobalFilter.trim().toLowerCase();

  const matchesFilters = useCallback(
    (row: Vulnerability) => {
      const text = `${row.VulnerabilityID} ${row.Title} ${row.PkgName}`.toLowerCase();
      const passText = normalizedSearch === "" || text.includes(normalizedSearch);
      const passSeverity = selectedSeverities.length === 0 || selectedSeverities.includes((row.Severity || "UNKNOWN").toUpperCase());
      const passStatus = selectedStatuses.length === 0 || selectedStatuses.includes((row.Status || "").toLowerCase());
      const cvssRange = resolveCvssRangeKey(row.CVSSScore, CVSS_RANGE_OPTIONS);
      const passCvss = selectedCvssRanges.length === 0 || selectedCvssRanges.includes(cvssRange);
      return passText && passSeverity && passStatus && passCvss;
    },
    [normalizedSearch, selectedCvssRanges, selectedSeverities, selectedStatuses],
  );

  const flatFiltered = useMemo(() => {
    const next = rows.filter((row): row is Vulnerability => row !== null && row !== undefined).filter((row) => matchesFilters(row));
    next.sort(compareByLatestCVE);
    return next;
  }, [rows, matchesFilters]);

  const groupedFiltered = useMemo<CategoryView[]>(() => {
    if (!isGlobal || !groupedRows) {
      return [];
    }

    const next: CategoryView[] = [];

    for (const group of groupedRows) {
      const visibleRows = (group.vulnerabilities || []).filter((row): row is Vulnerability => row !== null && row !== undefined).filter((row) => matchesFilters(row)).sort(compareByLatestCVE);
      if (visibleRows.length === 0) {
        continue;
      }

      next.push({
        image: group.image,
        totalCount: group.vulnerabilityCount,
        visibleRows,
        severityCounts: computeSeverityCounts(visibleRows),
        containerRunning: containerRunningByImage?.[group.image],
      });
    }

    return next.sort((a, b) => {
      if (a.totalCount !== b.totalCount) {
        return b.totalCount - a.totalCount;
      }
      return a.image.localeCompare(b.image);
    });
  }, [containerRunningByImage, groupedRows, isGlobal, matchesFilters]);

  const pagedGrouped = useMemo(() => {
    if (!isGlobal) {
      return [];
    }

    const start = pagination.pageIndex * pagination.pageSize;
    const end = start + pagination.pageSize;
    return groupedFiltered.slice(start, end);
  }, [groupedFiltered, isGlobal, pagination.pageIndex, pagination.pageSize]);

  const globalPageCount = Math.max(Math.ceil(groupedFiltered.length / pagination.pageSize), 1);
  const groupedSerialOffsets = useMemo(() => {
    const offsets: Record<string, number> = {};
    let running = 0;

    for (const group of groupedFiltered) {
      offsets[group.image] = running;
      running += group.visibleRows.length;
    }

    return offsets;
  }, [groupedFiltered]);
  const flatRecordCount = flatFiltered.length;
  const groupedRecordCount = groupedFiltered.reduce((total, group) => total + group.visibleRows.length, 0);
  const hasExpandedCategory = isGlobal && groupedFiltered.some((group) => Boolean(expandedCards[group.image]));

  const columns = useMemo<ColumnDef<Vulnerability>[]>(
    () => [
      {
        id: "serial",
        header: "S.No",
        cell: (ctx) => pagination.pageIndex * pagination.pageSize + ctx.row.index + 1,
      },
      {
        accessorKey: "VulnerabilityID",
        header: "CVE",
        cell: renderCveCell,
      },
      {
        accessorKey: "PkgName",
        header: "Package",
        cell: renderPackageCell,
      },
      {
        accessorKey: "Severity",
        header: "Severity",
        cell: renderSeverityCell,
      },
      { accessorKey: "Status", header: "Status" },
      {
        id: "cvss",
        header: "CVSS",
        cell: renderCvssCell,
      },
      { accessorKey: "InstalledVersion", header: "Installed" },
      {
        accessorKey: "FixedVersion",
        header: "Fixed",
        cell: renderFixedVersionCell,
      },
    ],
    [pagination.pageIndex, pagination.pageSize],
  );

  const table = useReactTable({
    data: flatFiltered,
    columns,
    state: { pagination },
    onPaginationChange: setPagination,
    getCoreRowModel: getCoreRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
  });

  useEffect(() => {
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
    setExpandedCards({});
    setCardPagination({});
  }, [globalFilter, selectedCvssRanges, selectedSeverities, selectedStatuses, isGlobal]);

  useEffect(() => {
    const onDocumentClick = (event: MouseEvent) => {
      const target = event.target as Node;

      if (severityDropdownRef.current && !severityDropdownRef.current.contains(target)) {
        severityDropdownRef.current.removeAttribute("open");
      }

      if (statusDropdownRef.current && !statusDropdownRef.current.contains(target)) {
        statusDropdownRef.current.removeAttribute("open");
      }

      if (cvssDropdownRef.current && !cvssDropdownRef.current.contains(target)) {
        cvssDropdownRef.current.removeAttribute("open");
      }
    };

    document.addEventListener("mousedown", onDocumentClick);
    return () => document.removeEventListener("mousedown", onDocumentClick);
  }, []);

  const severitySummary = getSeveritySummary(selectedSeverities);
  const statusSummary = getSelectedCountSummary(selectedStatuses);
  const cvssSummary = getSelectedCountSummary(selectedCvssRanges);
  const isLocalView = !isGlobal;

  return (
    <div className="cve-panel">
      <div className="table-toolbar">
        <div className="table-search-container">
          <div className="search-wrapper table-search-wrapper">
            <Search size={16} className="search-icon" />
            <input
              className="search-input table-search-input"
              value={globalFilter}
              onChange={(e) => setGlobalFilter(e.target.value)}
              placeholder={isGlobal ? "Search category CVEs, title, or package..." : "Search CVE ID, title, or package..."}
            />
          </div>
        </div>
        <details className="filter-dropdown" ref={severityDropdownRef}>
          <summary>Severity {severitySummary}</summary>
          <div className="filter-menu">
            <label>
              <input
                type="checkbox"
                checked={selectedSeverities.length === SEVERITY_OPTIONS.length}
                onChange={(e) => {
                  setSelectedSeverities(e.target.checked ? [...SEVERITY_OPTIONS] : []);
                }}
              />
              <span>ALL</span>
            </label>
            {SEVERITY_OPTIONS.map((severity) => (
              <label key={severity}>
                <input
                  type="checkbox"
                  checked={selectedSeverities.includes(severity)}
                  onChange={() => {
                    const next = selectedSeverities.includes(severity)
                      ? selectedSeverities.filter((s) => s !== severity)
                      : [...selectedSeverities, severity];
                    setSelectedSeverities(next);
                  }}
                />
                <span>{severity}</span>
              </label>
            ))}
          </div>
        </details>

        <details className="filter-dropdown" ref={statusDropdownRef}>
          <summary>
            Status {statusSummary}
          </summary>
          <div className="filter-menu">
            <label>
              <input
                type="checkbox"
                checked={selectedStatuses.length === STATUS_OPTIONS.length}
                onChange={(e) => {
                  setSelectedStatuses(e.target.checked ? [...STATUS_OPTIONS] : []);
                }}
              />
              <span>ALL</span>
            </label>
            {STATUS_OPTIONS.map((status) => (
              <label key={status}>
                <input
                  type="checkbox"
                  checked={selectedStatuses.includes(status)}
                  onChange={() => {
                    const next = selectedStatuses.includes(status)
                      ? selectedStatuses.filter((s) => s !== status)
                      : [...selectedStatuses, status];
                    setSelectedStatuses(next);
                  }}
                />
                <span>{status}</span>
              </label>
            ))}
          </div>
        </details>

        <details className="filter-dropdown" ref={cvssDropdownRef}>
          <summary>
            CVSS {cvssSummary}
          </summary>
          <div className="filter-menu">
            <label>
              <input
                type="checkbox"
                checked={selectedCvssRanges.length === CVSS_RANGE_OPTIONS.length}
                onChange={(e) => {
                  setSelectedCvssRanges(e.target.checked ? CVSS_RANGE_OPTIONS.map((option) => option.key) : []);
                }}
              />
              <span>ALL</span>
            </label>
            {CVSS_RANGE_OPTIONS.map((option) => (
              <label key={option.key}>
                <input
                  type="checkbox"
                  checked={selectedCvssRanges.includes(option.key)}
                  onChange={() => {
                    const next = selectedCvssRanges.includes(option.key)
                      ? selectedCvssRanges.filter((value) => value !== option.key)
                      : [...selectedCvssRanges, option.key];
                    setSelectedCvssRanges(next);
                  }}
                />
                <span>{option.label}</span>
              </label>
            ))}
          </div>
        </details>

        <button
          className="export-btn"
          onClick={() => exportFilteredCsv(isGlobal ? groupedFiltered : flatFiltered, Boolean(isGlobal))}
        >
          Export CSV
        </button>
      </div>

      <div className="table-meta-row">
        <div className="table-meta-left">
          <div className="record-count">Records: {isGlobal ? groupedRecordCount : flatRecordCount}</div>
          {isLocalView && (
            <InlinePagination
              pagination={pagination}
              pageCount={Math.max(table.getPageCount(), 1)}
              onPrev={() => table.previousPage()}
              onNext={() => table.nextPage()}
              canPrev={table.getCanPreviousPage()}
              canNext={table.getCanNextPage()}
            />
          )}
          {isGlobal && (
            <button
              type="button"
              className="expand-collapse-btn"
              onClick={() => setExpandedCards(hasExpandedCategory ? {} : createExpandedMap(groupedFiltered))}
              aria-label={hasExpandedCategory ? "Collapse all categories" : "Expand all categories"}
            >
              <span aria-hidden="true">{hasExpandedCategory ? "▸" : "▾"}</span>
              {hasExpandedCategory ? "Collapse" : "Expand"}
            </button>
          )}
        </div>
        <div className="active-filters">  
          {selectedSeverities.map((severity) => (
            <button
              key={`sev-${severity}`}
              className={`filter-pill severity-${severity.toLowerCase()}`}
              onClick={() => setSelectedSeverities(selectedSeverities.filter((s) => s !== severity))}
              title={`Remove ${severity}`}
            >
              {severity}
              <span className="pill-close">x</span>
            </button>
          ))}

          {selectedStatuses.map((status) => (
            <button
              key={`status-${status}`}
              className="filter-pill status-pill"
              onClick={() => setSelectedStatuses(selectedStatuses.filter((s) => s !== status))}
              title={`Remove ${status}`}
            >
              {status}
              <span className="pill-close">x</span>
            </button>
          ))}

          {selectedCvssRanges.map((range) => (
            <button
              key={`cvss-${range}`}
              className="filter-pill status-pill"
              onClick={() => setSelectedCvssRanges(selectedCvssRanges.filter((value) => value !== range))}
              title={`Remove ${range}`}
            >
              CVSS: {cvssRangeLabel(range, CVSS_RANGE_OPTIONS)}
              <span className="pill-close">x</span>
            </button>
          ))}
        </div>
      </div>

      <div className="cve-results-area">
        {isGlobal ? (
          <GlobalCardsSection
            pagedGrouped={pagedGrouped}
            expandedCards={expandedCards}
            selectedSeverities={selectedSeverities}
            severityOptions={SEVERITY_OPTIONS}
            cardPagination={cardPagination}
            groupedSerialOffsets={groupedSerialOffsets}
            setExpandedCards={setExpandedCards}
            setCardPagination={setCardPagination}
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                {table.getHeaderGroups().map((group) => (
                  <tr key={group.id}>
                    {group.headers.map((header) => (
                      <th key={header.id}>{flexRender(header.column.columnDef.header, header.getContext())}</th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody>
                {table.getRowModel().rows.length === 0 ? (
                  <tr>
                    <td colSpan={columns.length} className="table-empty-cell">No records yet.</td>
                  </tr>
                ) : (
                  table.getRowModel().rows.map((row) => (
                    <tr key={row.id}>
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                      ))}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {isGlobal && (
        <div className="table-pagination">
          <div className="page-size">
            <label htmlFor="page-size">Cards per page</label>
            <select
              id="page-size"
              value={pagination.pageSize}
              onChange={(e) => {
                const pageSize = Number(e.target.value);
                setPagination({ pageIndex: 0, pageSize });
              }}
            >
              {[5, 10].map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </div>

          <div className="page-info">Page {pagination.pageIndex + 1} of {globalPageCount}</div>

          <div className="page-actions">
            <button
              onClick={() => {
                setPagination((prev) => ({ ...prev, pageIndex: Math.max(prev.pageIndex - 1, 0) }));
              }}
              disabled={pagination.pageIndex <= 0}
            >
              Prev
            </button>
            <button
              onClick={() => {
                setPagination((prev) => ({ ...prev, pageIndex: Math.min(prev.pageIndex + 1, globalPageCount - 1) }));
              }}
              disabled={pagination.pageIndex >= globalPageCount - 1}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function computeSeverityCounts(rows: Vulnerability[]): Record<SeverityKey, number> {
  const counts: Record<SeverityKey, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };

  for (const row of rows) {
    const severity = (row.Severity || "UNKNOWN").toUpperCase() as SeverityKey;
    if (severity in counts) {
      counts[severity] += 1;
    } else {
      counts.UNKNOWN += 1;
    }
  }

  return counts;
}

function exportFilteredCsv(rows: CategoryView[] | Vulnerability[], grouped: boolean) {
  if (grouped) {
    const headers = ["Image", "CVE", "Package", "Severity", "Status", "CVSS", "Installed", "Fixed"];
    const groupedRows = rows as CategoryView[];
    const lines: string[] = [];

    for (const group of groupedRows) {
      for (const row of group.visibleRows) {
        const packages = row.PkgNames && row.PkgNames.length > 0 ? row.PkgNames.join(", ") : row.PkgName;
        const fixed = (row.Status || "").toLowerCase() === "affected" ? "N/A" : row.FixedVersion || "-";
        const values = [
          group.image,
          row.VulnerabilityID || "",
          packages || "",
          (row.Severity || "UNKNOWN").toUpperCase(),
          row.Status || "",
          formatCvssScore(row.CVSSScore),
          row.InstalledVersion || "",
          fixed,
        ];
        lines.push(values.map(csvEscape).join(","));
      }
    }

    downloadCsv([headers.join(","), ...lines].join("\n"));
    return;
  }

  const headers = ["CVE", "Package", "Severity", "Status", "CVSS", "Installed", "Fixed"];
  const flatRows = rows as Vulnerability[];

  const lines = flatRows.map((row) => {
    const packages = row.PkgNames && row.PkgNames.length > 0 ? row.PkgNames.join(", ") : row.PkgName;
    const fixed = (row.Status || "").toLowerCase() === "affected" ? "N/A" : row.FixedVersion || "-";
    const values = [
      row.VulnerabilityID || "",
      packages || "",
      (row.Severity || "UNKNOWN").toUpperCase(),
      row.Status || "",
      formatCvssScore(row.CVSSScore),
      row.InstalledVersion || "",
      fixed,
    ];

    return values.map(csvEscape).join(",");
  });

  downloadCsv([headers.join(","), ...lines].join("\n"));
}

function downloadCsv(csv: string) {
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `vulnerabilities-${new Date().toISOString().replaceAll(/[:.]/g, "-")}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

function csvEscape(value: string) {
  const safe = String(value ?? "");
  if (safe.includes(",") || safe.includes('"') || safe.includes("\n")) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

function compareByLatestCVE(a: Vulnerability, b: Vulnerability): number {
  const aParts = parseCVE(a.VulnerabilityID);
  const bParts = parseCVE(b.VulnerabilityID);

  if (aParts.year !== bParts.year) {
    return bParts.year - aParts.year;
  }
  if (aParts.seq !== bParts.seq) {
    return bParts.seq - aParts.seq;
  }

  return (b.VulnerabilityID || "").localeCompare(a.VulnerabilityID || "");
}

function parseCVE(id?: string): { year: number; seq: number } {
  if (!id) {
    return { year: 0, seq: 0 };
  }

  const match = /^CVE-(\d{4})-(\d+)$/i.exec(id.trim());
  if (!match) {
    return { year: 0, seq: 0 };
  }

  return {
    year: Number(match[1]) || 0,
    seq: Number(match[2]) || 0,
  };
}

function formatCvssScore(score?: number | string): string {
  if (score === undefined || score === null || score === "") {
    return "-";
  }

  const parsed = typeof score === "number" ? score : Number(score);
  if (!Number.isFinite(parsed)) {
    return "-";
  }

  return parsed.toFixed(1);
}

function resolveCvssRangeKey(score: number | string | undefined, options: CvssRangeOption[]): string {
  if (score === undefined || score === null || score === "") {
    return "unknown";
  }

  const parsed = typeof score === "number" ? score : Number(score);
  if (!Number.isFinite(parsed)) {
    return "unknown";
  }

  for (const option of options) {
    if (option.includeUnknown) {
      continue;
    }
    const min = option.min ?? Number.NEGATIVE_INFINITY;
    const max = option.max ?? Number.POSITIVE_INFINITY;
    if (parsed >= min && parsed <= max) {
      return option.key;
    }
  }

  return "unknown";
}

function cvssRangeLabel(key: string, options: CvssRangeOption[]): string {
  const option = options.find((value) => value.key === key);
  return option?.label ?? key;
}
