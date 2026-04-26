import { useEffect, useMemo, useState } from "react";
import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { Download, Search } from "lucide-react";
import { fetchAutomatedSBOM } from "../api/backend";
import { useAutomatedSBOM } from "../hooks/queries";
import type { AutomatedSBOMQuery, AutomatedSBOMRow } from "../types";

const DEFAULT_PAGE_SIZE = 25;

function asText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function csvEscape(value: string): string {
  return `"${value.replaceAll('"', '""')}"`;
}

const columns: ColumnDef<AutomatedSBOMRow>[] = [
  {
    header: "Images",
    accessorKey: "images",
    cell: ({ row }) => {
      const images = row.original.images?.length ? row.original.images : [row.original.image].filter(Boolean);
      return (
        <div className="sbom-image-list">
          {images.map((image) => (
            <span key={image} className="filter-pill severity-info severity-cell-pill sbom-chip">
              {image}
            </span>
          ))}
        </div>
      );
    },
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
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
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
      page: pagination.pageIndex,
      pageSize: pagination.pageSize,
    }),
    [pagination.pageIndex, pagination.pageSize, searchQuery],
  );

  const sbomQuery = useAutomatedSBOM(query);
  const rows = sbomQuery.data?.rows ?? [];
  const rowCount = sbomQuery.data?.rowCount ?? 0;
  const pageCount = Math.max(Math.ceil(rowCount / pagination.pageSize), 1);
  const pageStart = rowCount === 0 ? 0 : pagination.pageIndex * pagination.pageSize + 1;
  const pageEnd = Math.min((pagination.pageIndex + 1) * pagination.pageSize, rowCount);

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
      search: query.search,
      page: 0,
      pageSize: Math.max(rowCount, 1),
    });

    const header = ["Images", "Type", "Component Name", "Version", "Package Manager", "License", "Linked CVEs", "PURL"];
    const csvRows = [
      header.map(csvEscape).join(","),
      ...exportResult.rows.map((row) => [
        row.images?.length ? row.images.join("; ") : row.image,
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
              placeholder="Search by image or component..."
            />
          </div>
        </div>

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
