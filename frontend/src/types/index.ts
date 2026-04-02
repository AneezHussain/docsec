export type ContainerItem = {
  id: string;
  name: string;
  image: string;
  imageId: string;
  status: string;
  running: boolean;
};

export type Vulnerability = {
  VulnerabilityID: string;
  PkgName: string;
  PkgNames?: string[];
  InstalledVersion: string;
  FixedVersion: string;
  Status: string;
  Severity: string;
  Title: string;
  PrimaryURL: string;
  CVSSScore?: number | string;
  image?: string;
  affectedImages?: string[];
};

export type ScanResult = {
  image: string;
  scannedAt: string;
  vulnerabilities: Vulnerability[];
};

export type ImageVulnerabilityGroup = {
  image: string;
  vulnerabilityCount: number;
  vulnerabilities: Vulnerability[];
};

export type ManualReport = {
  id: string;
  image: string;
  registry: string;
  scannedAt: string;
  vulnerabilities: Vulnerability[];
  saved: boolean;
  savedAt?: string;
};

export type ManualScanState = {
  activeReport?: ManualReport | null;
  savedReports: ManualReport[];
};

export type ManualScanRequest = {
  image: string;
  username?: string;
  password?: string;
  authUrl?: string;
};

export type PromSeries = {
  metric: Record<string, string>;
  values: [number, string][];
};

export type PromRangeResponse = {
  status: "success" | "error";
  data: {
    resultType: string;
    result: PromSeries[];
  };
};
