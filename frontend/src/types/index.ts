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
  sbomFormat?: string;
  sbomSpecVersion?: string;
  sbomComponents?: AutomatedSBOMComponent[];
};

export type AutomatedSBOMComponent = {
  type: string;
  name: string;
  version: string;
  packageManager: string;
  license: string;
  purl: string;
  linkedVulnerabilities?: string[];
};

export type AutomatedSBOMRow = {
  image: string;
  images?: string[];
  scannedAt: string;
  type: string;
  name: string;
  version: string;
  packageManager: string;
  license: string;
  purl: string;
  linkedVulnerabilities?: string[];
  linkedVulnerabilityCount: number;
};

export type AutomatedSBOMResponse = {
  rows: AutomatedSBOMRow[];
  rowCount: number;
};

export type AutomatedSBOMQuery = {
  image?: string;
  search?: string;
  type?: string;
  manager?: string;
  license?: string;
  page: number;
  pageSize: number;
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
