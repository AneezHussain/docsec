import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  cleanupUnsavedManualReports,
  deleteManualReport,
  fetchAutomatedSBOM,
  fetchAllVulnerabilities,
  fetchContainers,
  fetchManualScanState,
  runManualScan,
  saveManualReport,
} from "../api/backend";
import { queryRange } from "../api/prometheus";
import type { AutomatedSBOMQuery, ManualScanRequest } from "../types";

export type TrendWindow = "1m" | "10m" | "1h" | "24h" | "30d" | "1mo";

export function useContainers() {
  return useQuery({
    queryKey: ["containers"],
    queryFn: fetchContainers,
    refetchInterval: 30000,
  });
}

export function useAllVulnerabilities() {
  return useQuery({
    queryKey: ["vulnerabilities", "all"],
    queryFn: fetchAllVulnerabilities,
    refetchInterval: 30000,
  });
}

export function useManualScanState() {
  return useQuery({
    queryKey: ["manual-scans"],
    queryFn: fetchManualScanState,
    refetchInterval: 30000,
  });
}

export function useSeverityTrend(image: string | null, window: TrendWindow) {
  return useQuery({
    queryKey: ["prometheus", "trend", image, window],
    queryFn: async () => {
      const end = new Date();
      const { start, step } = resolveTrendWindow(window, end);
      const q = image
        ? `count by (severity) (count by (severity, cve_id) (trivy_cve_presence_by_severity{image="${image}"}))`
        : "count by (severity) (count by (severity, cve_id) (trivy_cve_presence_by_severity))";
      // Use a wider lookback to avoid dropping short spikes due to scrape jitter.
      return queryRange(q, start, end, step, 300);
    },
    refetchInterval: 60000,
  });
}

export function useImageTrend(window: TrendWindow) {
  return useQuery({
    queryKey: ["prometheus", "image-trend", window],
    queryFn: async () => {
      const end = new Date();
      const { start, step } = resolveTrendWindow(window, end);
      // Query raw per-sample totals by image so both spikes and lows remain visible.
      const q = "sum by (image) (trivy_cve_count_by_severity)";
      return queryRange(q, start, end, step, 300);
    },
    refetchInterval: 60000,
  });
}

export function useRunManualScanMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (payload: ManualScanRequest) => runManualScan(payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["manual-scans"] });
    },
  });
}

export function useSaveManualReportMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (id: string) => saveManualReport(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["manual-scans"] });
    },
  });
}

export function useDeleteManualReportMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (id: string) => deleteManualReport(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["manual-scans"] });
    },
  });
}

export function useCleanupUnsavedManualReportsMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: cleanupUnsavedManualReports,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["manual-scans"] });
    },
  });
}

export function useAutomatedSBOM(query: AutomatedSBOMQuery) {
  return useQuery({
    queryKey: ["sbom", query],
    queryFn: () => fetchAutomatedSBOM(query),
    placeholderData: keepPreviousData,
    refetchInterval: 30000,
  });
}

function resolveTrendWindow(window: TrendWindow, end: Date): { start: Date; step: string } {
  switch (window) {
    case "1m":
      return { start: new Date(end.getTime() - 1 * 60 * 1000), step: "5s" };
    case "10m":
      return { start: new Date(end.getTime() - 10 * 60 * 1000), step: "10s" };
    case "1h":
      return { start: new Date(end.getTime() - 1 * 60 * 60 * 1000), step: "30s" };
    case "24h":
      return { start: new Date(end.getTime() - 24 * 60 * 60 * 1000), step: "2m" };
    case "30d":
      return { start: new Date(end.getTime() - 30 * 24 * 60 * 60 * 1000), step: "15m" };
    case "1mo":
      return { start: new Date(end.getTime() - 31 * 24 * 60 * 60 * 1000), step: "15m" };
    default:
      return { start: new Date(end.getTime() - 24 * 60 * 60 * 1000), step: "2m" };
  }
}

