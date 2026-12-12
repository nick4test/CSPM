export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type ViewName =
  | "overview"
  | "graph"
  | "findings"
  | "projects"
  | "scan"
  | "settings"
  | "account";

export interface UserInfo {
  id: string;
  username: string;
  role: string;
  created_at?: string;
  last_login?: string;
}

export interface ProjectInfo {
  available?: boolean;
  source?: string;
  project_id?: string;
  id: string;
  name: string;
  active?: boolean;
  bytes?: number;
  sha256?: string;
  filename?: string;
  profile?: string;
  regions?: string;
  generated_at?: string;
  uploaded_at?: string;
  findings?: number;
  permission_gaps?: number;
  severity_counts?: Record<string, number>;
}

export interface FindingItem {
  check: string;
  resource: string;
  severity: Severity;
  detail: string;
  ref: string;
  raw?: Record<string, unknown>;
}

export interface FlatRecord {
  i: number;
  check: string;
  checkId: string;
  findingId?: string;
  domain: string;
  mitre: string;
  severity: Severity;
  resource: string;
  detail: string;
  ref: string;
  svc: string;
  gap: boolean;
}

export interface CheckGroup {
  id: string;
  check: string;
  count: number;
  worst: Severity;
  counts: Record<string, number>;
  samples: string[];
  searchText: string;
  findings: FindingItem[];
  loaded: boolean;
  sampleDetail: string;
  sampleRec: string;
  svc: string;
  svcIcon: string;
  svcHeight: number;
}

export interface DomainData {
  domain: string;
  mitre: string;
  findings: FindingItem[];
  gaps: FindingItem[];
  total: number;
  counts: Record<string, number>;
  worst: Severity;
  checksList: CheckGroup[];
}

export interface ReportTotals {
  total: number;
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  INFO: number;
  gaps: number;
}

export interface ReportData {
  project_id?: string;
  project_name?: string;
  profile: string;
  regions: string;
  generated_at: string;
  domains: Record<string, DomainData>;
  totals: ReportTotals;
  flat: FlatRecord[] | null;
  scanned_resources: Record<string, string[] | number>;
  resCats: { cat: string; n: number }[];
  summary: Record<string, unknown>;
  findings_linked?: number;
  resource_total?: number;
}

export interface ResourceRow {
  name: string;
  cat: string;
  cats: string[];
  count: number;
  worst?: Severity;
  counts?: Record<string, number>;
  checks: string[];
}

export interface ApiKeyItem {
  id: string;
  name: string;
  created_at: string;
  expires_at: number | null;
  last_used_at: string | null;
  revoked: boolean;
}

export interface LocalProject {
  id: string;
  name: string;
  profile: string;
  findings: number;
  raw: unknown;
}

export type InspectTarget =
  | { kind: "attacker" }
  | { kind: "acct" }
  | { kind: "domain"; domain: string }
  | { kind: "check"; id: string; domain: string; check: string }
  | {
      kind: "finding";
      id: string;
      domain: string;
      check: string;
      resource: string;
      severity: Severity;
      detail: string;
      ref: string;
      svc: string;
      raw?: Record<string, unknown>;
    };

export interface ScannerRule {
  name: string;
  label: string;
  scope: "global" | "region";
  order: number;
  needs_org: boolean;
  needs_lookback: boolean;
}

export interface AwsProfileInfo {
  name: string;
  region: string;
  source: string;
}

export interface ScannerInfoResponse {
  rules: ScannerRule[];
  profiles: AwsProfileInfo[];
  common_regions: string[];
  default_region: string;
  default_lookback: number;
  max_lookback: number;
  max_active_jobs: number;
}

export interface ScannerTestResult {
  ok: boolean;
  account_id?: string;
  arn?: string;
  user_id?: string;
  region?: string;
  error?: string;
}

export interface ScanLogEntry {
  ts: string;
  level: string;
  message: string;
}

export interface ScanJob {
  id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  project_name: string;
  auth_mode: string;
  profile: string;
  account_id: string;
  region: string;
  regions: string[];
  lookback: number;
  rules: string[];
  activate: boolean;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  total_steps: number;
  completed_steps: number;
  progress: number;
  current_rule: string;
  current_region: string;
  findings_count: number;
  permission_gaps_count: number;
  scanned_categories: number;
  logs: ScanLogEntry[];
  project: ProjectInfo | null;
  error: string;
}
