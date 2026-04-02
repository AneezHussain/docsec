import { api } from "./client";
import type { ContainerItem, ManualReport, ManualScanRequest, ManualScanState, ScanResult } from "../types";

function normalizeReport<T extends { vulnerabilities?: unknown }>(report: T): T & { vulnerabilities: ManualReport["vulnerabilities"] } {
  return {
    ...report,
    vulnerabilities: Array.isArray(report?.vulnerabilities)
      ? report.vulnerabilities.filter(Boolean)
      : [],
  };
}

export async function fetchContainers(): Promise<ContainerItem[]> {
  const { data } = await api.get<ContainerItem[]>("/api/containers");
  return data;
}

export async function fetchAllVulnerabilities(): Promise<ScanResult[]> {
  const { data } = await api.get<ScanResult[]>("/api/vulnerabilities/all");
  return (Array.isArray(data) ? data : []).map((result) => normalizeReport(result));
}

export async function fetchManualScanState(): Promise<ManualScanState> {
  const { data } = await api.get<ManualScanState>("/api/manual-scans");
  return {
    activeReport: data?.activeReport ? normalizeReport(data.activeReport) : null,
    savedReports: Array.isArray(data?.savedReports)
      ? data.savedReports.map((report) => normalizeReport(report))
      : [],
  };
}

export async function runManualScan(payload: ManualScanRequest): Promise<ManualReport> {
  const { data } = await api.post<ManualReport>("/api/manual-scans", payload, { timeout: 0 });
  return normalizeReport(data);
}

export async function saveManualReport(id: string): Promise<ManualReport> {
  const { data } = await api.post<ManualReport>(`/api/manual-scans/${id}/save`);
  return normalizeReport(data);
}

export async function deleteManualReport(id: string): Promise<void> {
  await api.delete(`/api/manual-scans/${id}`);
}

export async function cleanupUnsavedManualReports(): Promise<void> {
  await api.post("/api/manual-scans/cleanup-unsaved");
}
