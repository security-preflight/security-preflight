// Report types. Public contract: see schemas/report.v1.json. Change both together.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
export type FindingStatus = 'confirmed' | 'needs_review';
export type Verdict = 'GO' | 'REVIEW' | 'NO-GO';
export type FindingScope = 'project' | 'repo';

export interface Location {
  file: string;
  startLine: number;
  endLine: number;
}

export interface ReviewQuestion {
  question: string;
  confirm_if: string;
  dismiss_if: string;
}

export interface Finding {
  id: string;
  rule: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  project: string;
  location: Location;
  occurrences: number;
  lines?: Array<[number, number]>;
  evidence: string;
  why: string;
  fix: { summary: string; steps: string[] };
  verify: string;
  review?: ReviewQuestion;
  docs: string;
  surface?: string[];
  /** A needs_review finding that must be answered once (fixed, or dismissed with a reason) before the verdict can be GO. */
  blocking?: boolean;
  /** Hash of the cited code (handler and helpers, or the cited lines). A dismissal recorded with it lapses when the code changes. */
  code_hash?: string;
  /** project: judged with its project (default). repo: a problem whatever is deployed; counted in every project's verdict. */
  scope?: FindingScope;
  suppressed?: { reason: string; source: 'config' | 'inline' | 'baseline'; by?: 'agent' | 'user'; at?: string };
  /** A dismissal exists for this finding but the code changed since it was recorded. */
  dismissal_outdated?: { reason: string; date?: string };
}

export interface ProjectInfo {
  root: string;
  name: string;
  packs: string[];
  /** The Wrangler config in the project (the user's file). */
  config: string | null;
  /** The config Wrangler really deploys when a framework adapter redirects it (.wrangler/deploy/config.json). */
  deployed_config?: string | null;
  /** This project's own findings plus repo-scope findings. */
  verdict?: Verdict;
  summary?: Summary;
}

export type GuardStatus = 'found' | 'none_found' | 'unknown';
export type GuardKind =
  'session' | 'bearer' | 'jwt' | 'api_key' | 'basic' | 'access_jwt' | 'signature' | 'rls' | 'rate_limit' | 'challenge';
export type IdentitySource = 'verified_token' | 'client_header' | 'client_param' | 'unknown';
export type Exposure = 'public' | 'authenticated' | 'admin' | 'unknown';
export type SurfaceKind =
  | 'http_route'
  | 'server_action'
  | 'rpc'
  | 'db_table'
  | 'storage_bucket'
  | 'realtime_channel'
  | 'webhook'
  | 'cron_http'
  | 'static_dir'
  | 'mcp_tool';

export interface Evidence {
  file: string;
  line: number;
  note: string;
}

export interface SurfaceEntry {
  id: string;
  kind: SurfaceKind;
  project: string;
  method: string;
  path: string;
  location: { file: string; line: number };
  guard: {
    status: GuardStatus;
    kinds: GuardKind[];
    identity_source: IdentitySource;
    evidence: Evidence[];
  };
  effects: string[];
  inputs: string[];
  exposure: Exposure;
  description?: string;
}

export interface Summary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  needs_review: number;
  /** needs_review findings marked blocking (counted in needs_review too). */
  blocking_review: number;
  suppressed: number;
}

/** Result of the dependency check (absent when it did not run). */
export interface DependencyReport {
  status: 'complete' | 'incomplete' | 'skipped';
  /** Why it is incomplete or skipped. */
  note?: string;
  manifests: string[];
  packages: number;
  direct: number;
  /** Packages judged block / caution. */
  block: number;
  caution: number;
  ms?: number;
}

export interface Report {
  schema: string;
  tool: { name: string; version: string };
  verdict: Verdict;
  summary: Summary;
  projects: ProjectInfo[];
  surface: {
    entries: number;
    public: number;
    unknown: number;
    public_with_writes: number;
    list?: SurfaceEntry[];
  };
  findings: Finding[];
  next_steps: string[];
  dependencies?: DependencyReport;
  errors?: Array<{ file: string; message: string }>;
  stats?: { files: number; parsed: number; ms: number; cache?: 'off' | 'cold' | 'partial' | 'warm' };
}
