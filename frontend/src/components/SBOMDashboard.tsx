import { useEffect, useMemo, useRef, useState } from "react";
import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { Download, Search, SlidersHorizontal } from "lucide-react";
import { fetchAutomatedSBOM } from "../api/backend";
import { useAutomatedSBOM } from "../hooks/queries";
import type { AutomatedSBOMQuery, AutomatedSBOMRow } from "../types";

const DEFAULT_PAGE_SIZE = 50;

type ActiveFilter = {
  label: "Type" | "Manager" | "License";
  value: string;
  clear: () => void;
};

function asText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function csvEscape(value: string): string {
  return `"${value.replaceAll('"', '""')}"`;
}

function buildActiveFilters(
  appliedTypes: string[],
  appliedManagers: string[],
  appliedLicenses: string[],
  onClearType: (value: string) => void,
  onClearManager: (value: string) => void,
  onClearLicense: (value: string) => void,
): ActiveFilter[] {
  const filters: ActiveFilter[] = [];

  for (const value of appliedTypes) {
    filters.push({
      label: "Type",
      value,
      clear: () => onClearType(value),
    });
  }

  for (const value of appliedManagers) {
    filters.push({
      label: "Manager",
      value,
      clear: () => onClearManager(value),
    });
  }

  for (const value of appliedLicenses) {
    filters.push({
      label: "License",
      value,
      clear: () => onClearLicense(value),
    });
  }

  return filters;
}

const columns: ColumnDef<AutomatedSBOMRow>[] = [
  {
    header: "Image",
    accessorKey: "image",
  },
  {
    header: "Type",
    accessorKey: "type",
    cell: ({ getValue }) => {
      const value = asText(getValue()).trim();
      return <span className="filter-pill severity-low severity-cell-pill">{value || "-"}</span>;
    },
  },
  {
    header: "Component Name",
    accessorKey: "name",
  },
  {
    header: "Version",
    accessorKey: "version",
  },
  {
    header: "Package Manager",
    accessorKey: "packageManager",
    cell: ({ getValue }) => {
      const value = asText(getValue()).trim();
      return <span className="filter-pill severity-medium severity-cell-pill">{value || "unknown"}</span>;
    },
  },
  {
    header: "License",
    accessorKey: "license",
    cell: ({ getValue }) => {
      const license = asText(getValue()).trim();
      return <span className="filter-pill severity-unknown severity-cell-pill">{license || "N/A"}</span>;
    },
  },
  {
    header: "Linked CVEs",
    accessorKey: "linkedVulnerabilityCount",
    cell: ({ row }) => {
      const count = row.original.linkedVulnerabilityCount;
      return <span className="sbom-count-pill">{count}</span>;
    },
  },
  {
    header: "PURL",
    accessorKey: "purl",
    cell: ({ getValue }) => {
      const purl = asText(getValue()).trim();
      return (
        <span className="sbom-purl" title={purl}>
          {purl || "-"}
        </span>
      );
    },
  },
];

export function SBOMDashboard() {
  const filterDropdownRef = useRef<HTMLDetailsElement | null>(null);
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [pendingType, setPendingType] = useState("");
  const [pendingManager, setPendingManager] = useState("");
  const [pendingLicense, setPendingLicense] = useState("");
  const [appliedTypes, setAppliedTypes] = useState<string[]>([]);
  const [appliedManagers, setAppliedManagers] = useState<string[]>([]);
  const [appliedLicenses, setAppliedLicenses] = useState<string[]>([]);
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: DEFAULT_PAGE_SIZE });

  useEffect(() => {
    const timeoutId = globalThis.setTimeout(() => {
      setSearchQuery(searchInput.trim());
      setPagination((prev) => ({ ...prev, pageIndex: 0 }));
    }, 300);

    return () => {
      globalThis.clearTimeout(timeoutId);
    };
  }, [searchInput]);

  const query = useMemo<AutomatedSBOMQuery>(
    () => ({
      search: searchQuery,
      type: appliedTypes.join(","),
      manager: appliedManagers.join(","),
      license: appliedLicenses.join(","),
      page: pagination.pageIndex,
      pageSize: pagination.pageSize,
    }),
    [appliedLicenses, appliedManagers, appliedTypes, pagination.pageIndex, pagination.pageSize, searchQuery],
  );

  const sbomQuery = useAutomatedSBOM(query);
  const rows = sbomQuery.data?.rows ?? [];
  const rowCount = sbomQuery.data?.rowCount ?? 0;
  const pageCount = Math.max(Math.ceil(rowCount / pagination.pageSize), 1);
  const pageStart = rowCount === 0 ? 0 : pagination.pageIndex * pagination.pageSize + 1;
  const pageEnd = Math.min((pagination.pageIndex + 1) * pagination.pageSize, rowCount);

  const clearTypeFilter = (value: string) => {
    setAppliedTypes((prev) => prev.filter((item) => item !== value));
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
  };

  const clearManagerFilter = (value: string) => {
    setAppliedManagers((prev) => prev.filter((item) => item !== value));
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
  };

  const clearLicenseFilter = (value: string) => {
    setAppliedLicenses((prev) => prev.filter((item) => item !== value));
    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
  };

  const activeFilters = buildActiveFilters(
    appliedTypes,
    appliedManagers,
    appliedLicenses,
    clearTypeFilter,
    clearManagerFilter,
    clearLicenseFilter,
  );

  const managerOptions = useMemo(() => {
    const values = new Set<string>();
    for (const row of rows) {
      if (row.packageManager) {
        values.add(row.packageManager);
      }
    }
    return Array.from(values).sort((a, b) => a.localeCompare(b));
  }, [rows]);

  const typeOptions = useMemo(() => {
    const values = new Set<string>();
    for (const row of rows) {
      if (row.type) {
        values.add(row.type);
      }
    }
    return Array.from(values).sort((a, b) => a.localeCompare(b));
  }, [rows]);

  useEffect(() => {
    if (!pendingType && typeOptions.length > 0) {
      setPendingType(typeOptions[0]);
    }
  }, [pendingType, typeOptions]);

  useEffect(() => {
    if (!pendingManager && managerOptions.length > 0) {
      setPendingManager(managerOptions[0]);
    }
  }, [managerOptions, pendingManager]);

  useEffect(() => {
    const onDocumentClick = (event: MouseEvent) => {
      const target = event.target as Node;
      if (filterDropdownRef.current && !filterDropdownRef.current.contains(target)) {
        filterDropdownRef.current.removeAttribute("open");
      }
    };

    document.addEventListener("mousedown", onDocumentClick);
    return () => document.removeEventListener("mousedown", onDocumentClick);
  }, []);

  const table = useReactTable({
    data: rows,
    columns,
    getCoreRowModel: getCoreRowModel(),
    manualFiltering: true,
    manualPagination: true,
    rowCount,
    state: {
      pagination,
    },
    onPaginationChange: setPagination,
  });

  const exportCsv = async () => {
    const exportResult = await fetchAutomatedSBOM({
      image: query.image,
      search: query.search,
      type: query.type,
      manager: query.manager,
      license: query.license,
      page: 0,
      pageSize: Math.max(rowCount, 1),
    });

    const header = ["Image", "Type", "Component Name", "Version", "Package Manager", "License", "Linked CVEs", "PURL"];
    const csvRows = [
      header.map(csvEscape).join(","),
      ...exportResult.rows.map((row) => [
        row.image,
        row.type,
        row.name,
        row.version,
        row.packageManager,
        row.license,
        String(row.linkedVulnerabilityCount),
        row.purl,
      ].map((value) => csvEscape(String(value ?? ""))).join(",")),
    ];

    const blob = new Blob([csvRows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "sbom-export.csv";
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const applyFilters = () => {
    if (pendingType) {
      setAppliedTypes((prev) => (prev.includes(pendingType) ? prev : [...prev, pendingType]));
    }
    if (pendingManager) {
      setAppliedManagers((prev) => (prev.includes(pendingManager) ? prev : [...prev, pendingManager]));
    }
    const license = pendingLicense.trim();
    if (license) {
      setAppliedLicenses((prev) => (prev.includes(license) ? prev : [...prev, license]));
      setPendingLicense("");
    }

    setPagination((prev) => ({ ...prev, pageIndex: 0 }));
    filterDropdownRef.current?.removeAttribute("open");
  };

  const renderTableBody = () => {
    if (sbomQuery.isLoading) {
      return (
        <tr>
          <td colSpan={columns.length} className="table-empty-cell">Loading SBOM records...</td>
        </tr>
      );
    }

    if (rows.length === 0) {
      return (
        <tr>
          <td colSpan={columns.length} className="table-empty-cell">No SBOM rows matched your current filters.</td>
        </tr>
      );
    }

    return table.getRowModel().rows.map((row) => (
      <tr key={row.id}>
        {row.getVisibleCells().map((cell) => (
          <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
        ))}
      </tr>
    ));
  };

  return (
    <>
      <header className="hero">
        <h2>SBOM List Search</h2>
        <p>
          Explore SBOM components produced by automated Trivy scans across your monitored container images.
        </p>
      </header>

      <section className="panel sbom-panel">
        <div className="sbom-toolbar-main">
          <div className="search-wrapper sbom-search-wrapper">
            <Search size={16} className="search-icon" />
            <input
              className="search-input"
              type="text"
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="Search by image, component, manager, license..."
            />
          </div>

          <details className="filter-dropdown sbom-filter-dropdown" ref={filterDropdownRef}>
            <summary>
              <SlidersHorizontal size={14} />
              Filters
            </summary>
            <div className="filter-menu sbom-filter-menu">
              <label className="manual-field">
                <span>Component Type</span>
                <select
                  value={pendingType}
                  onChange={(event) => {
                    setPendingType(event.target.value);
                  }}
                >
                  {typeOptions.map((value) => (
                    <option key={value} value={value}>{value}</option>
                  ))}
                </select>
              </label>

              <label className="manual-field">
                <span>Package Manager</span>
                <select
                  value={pendingManager}
                  onChange={(event) => {
                    setPendingManager(event.target.value);
                  }}
                >
                  {managerOptions.map((value) => (
                    <option key={value} value={value}>{value}</option>
                  ))}
                </select>
              </label>

              <label className="manual-field">
                <span>License contains</span>
                <input
                  value={pendingLicense}
                  onChange={(event) => {
                    setPendingLicense(event.target.value);
                  }}
                  placeholder="e.g. MIT"
                />
              </label>

              <div className="sbom-filter-actions">
                <button type="button" className="export-btn" onClick={applyFilters}>Apply Filters</button>
              </div>
            </div>
          </details>
        </div>

        {activeFilters.length > 0 ? (
          <div className="active-filters sbom-active-filters">
            {activeFilters.map((filter) => (
              <button key={`${filter.label}-${filter.value}`} type="button" className="filter-pill" onClick={filter.clear}>
                <span>{filter.label}: {filter.value}</span>
                <span className="pill-close">×</span>
              </button>
            ))}
          </div>
        ) : null}

        <div className="sbom-table-meta">
          <div className="sbom-meta-left">
            <div className="inline-pagination sbom-inline-pagination sbom-page-inline">
              <span className="page-info">Page {pagination.pageIndex + 1} of {pageCount}</span>
              <div className="page-actions sbom-page-actions">
                <button
                  type="button"
                  onClick={() => table.previousPage()}
                  disabled={!table.getCanPreviousPage()}
                >
                  Previous
                </button>
                <button
                  type="button"
                  onClick={() => table.nextPage()}
                  disabled={!table.getCanNextPage()}
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          <div className="sbom-meta-right">
            <span className="sbom-results-badge">Found {rowCount} results</span>
            <button type="button" className="export-btn sbom-export-btn" onClick={exportCsv}>
              <Download size={14} />
              Export to CSV
            </button>
          </div>
        </div>

        <div className="table-wrap sbom-table-wrap">
          <table>
            <thead>
              {table.getHeaderGroups().map((headerGroup) => (
                <tr key={headerGroup.id}>
                  {headerGroup.headers.map((header) => (
                    <th key={header.id}>
                      {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>{renderTableBody()}</tbody>
          </table>
        </div>

        <div className="table-pagination sbom-table-pagination">
          <span className="page-info">Showing {pageStart}-{pageEnd} of {rowCount}</span>
        </div>
      </section>
    </>
  );
}
