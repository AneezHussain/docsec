import type { ImageVulnerabilityGroup, ManualReport, ScanResult, Vulnerability } from "../types";

export type VulnerabilityCounts = {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  FIXABLE: number;
  NOFIX: number;
};

export function selectResult(results: ScanResult[], image: string | null): ScanResult | null {
  if (!image) return null;
  return results.find((result) => result.image === image) ?? null;
}

export function aggregateVulnerabilities(results: ScanResult[]): Vulnerability[] {
  const rows: Vulnerability[] = [];

  for (const result of results) {
    if (!Array.isArray(result.vulnerabilities)) continue;

    for (const vuln of result.vulnerabilities) {
      if (!vuln) continue;

      // Keep each CVE occurrence as a separate row so package-level duplicates remain visible.
      rows.push({
        ...vuln,
        image: result.image,
        affectedImages: [result.image],
      });
    }
  }

  return rows;
}

export function groupVulnerabilitiesByImage(results: ScanResult[]): ImageVulnerabilityGroup[] {
  const groups: ImageVulnerabilityGroup[] = [];

  for (const result of results) {
    if (!Array.isArray(result.vulnerabilities)) {
      continue;
    }

    const vulnerabilities = result.vulnerabilities.filter(Boolean).map((vuln) => ({
      ...vuln,
      image: result.image,
      affectedImages: [result.image],
    }));

    groups.push({
      image: result.image,
      vulnerabilityCount: vulnerabilities.length,
      vulnerabilities,
    });
  }

  return groups.sort((a, b) => {
    if (a.vulnerabilityCount !== b.vulnerabilityCount) {
      return b.vulnerabilityCount - a.vulnerabilityCount;
    }
    return a.image.localeCompare(b.image);
  });
}

export function deduplicateByVulnerabilityId(rows: Vulnerability[]): Vulnerability[] {
  const seen = new Set<string>();
  const deduplicated: Vulnerability[] = [];

  for (const row of rows) {
    if (!row) {
      continue;
    }

    const id = (row.VulnerabilityID || "").trim();
    if (id === "" || seen.has(id)) {
      continue;
    }

    seen.add(id);
    deduplicated.push(row);
  }

  return deduplicated;
}

export function latestScan(results: Array<ScanResult | ManualReport>): string | null {
  if (results.length === 0) return null;
  return results
    .map((result) => result.scannedAt)
    .filter((value): value is string => Boolean(value))
    .sort((a, b) => new Date(b).getTime() - new Date(a).getTime())[0] ?? null;
}

export function computeCounts(rows: Vulnerability[]): VulnerabilityCounts {
  const severityCounts: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let FIXABLE = 0;
  let NOFIX = 0;

  for (const vulnerability of rows) {
    if (!vulnerability) {
      continue;
    }

    const severity = (vulnerability.Severity || "UNKNOWN").toUpperCase();
    incrementSeverityCount(severityCounts, severity);

    const status = (vulnerability.Status || "").toLowerCase();
    if (status === "fixed" && (vulnerability.FixedVersion || "").trim() !== "") FIXABLE++;
    if (isNoFixStatus(status)) NOFIX++;
  }

  return {
    CRITICAL: severityCounts.CRITICAL,
    HIGH: severityCounts.HIGH,
    MEDIUM: severityCounts.MEDIUM,
    LOW: severityCounts.LOW,
    FIXABLE,
    NOFIX,
  };
}

function isNoFixStatus(status: string): boolean {
  return status === "affected"
    || status === "will_not_fix"
    || status === "fix_deferred"
    || status === "end_of_life";
}

function incrementSeverityCount(severityCounts: Record<string, number>, severity: string): void {
  if (severity in severityCounts) {
    severityCounts[severity] += 1;
  }
}