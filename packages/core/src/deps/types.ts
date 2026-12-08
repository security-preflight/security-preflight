// Dependency checks: shared types. Network access goes through the injected Fetch, caching through DepCache.
import type { DependencyReport, Severity } from '../schema/types';

export type Ecosystem = 'npm' | 'pypi';
export type DeclKind = 'registry' | 'git' | 'url' | 'file' | 'workspace' | 'link' | 'local' | 'alias';

/** One dependency as declared in a manifest or resolved in a lockfile. */
export interface DepDecl {
  ecosystem: Ecosystem;
  /** Registry name (npm as written; PyPI normalised per PEP 503). */
  name: string;
  /** The range or specifier as written ('' when none). */
  spec: string;
  /** Resolved version from a lockfile or an exact pin, else null. */
  version: string | null;
  direct: boolean;
  dev: boolean;
  kind: DeclKind;
  /** Manifest for direct dependencies, lockfile for transitive ones. */
  file: string;
  line: number;
  /** A private registry or index that serves this name (host), when one is configured. */
  privateRegistry: string | null;
  /** A private or extra index is configured that is consulted together with the public registry (pip --extra-index-url, npm registry proxies). */
  mixedRegistry: string | null;
}

export interface DepIssue {
  kind: 'no_lockfile' | 'lock_untracked' | 'wildcard' | 'git' | 'url' | 'unpinned';
  ecosystem: Ecosystem;
  file: string;
  line: number;
  name?: string;
  detail: string;
}

export interface DepInventory {
  /** Manifests and lockfiles that were read. */
  manifests: string[];
  decls: DepDecl[];
  issues: DepIssue[];
}

export interface VersionFacts {
  published?: string | null;
  deprecated?: string | null;
  installScript?: boolean | null;
  yanked?: boolean | null;
  /** The version does not exist on the registry. */
  missing?: boolean;
}

/** What the registries say about one package. status 'error' means the lookup failed or timed out: never read as missing. */
export interface PackageFacts {
  ecosystem: Ecosystem;
  name: string;
  status: 'found' | 'missing' | 'error';
  /** npm replaced the package with a security placeholder (0.0.1-security). */
  securityHolder?: boolean;
  /** First publication (ISO), when known. */
  created?: string | null;
  latest?: string | null;
  /** Facts for the versions that were asked about (resolved version, or latest). */
  versions?: Record<string, VersionFacts>;
  weeklyDownloads?: number | null;
  /** For scoped npm names: does the scope exist, and does it own public packages? */
  scope?: { status: 'found' | 'missing' | 'error'; hasPublicPackages: boolean } | null;
}

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  malware: boolean;
  /** CVSS base score (computed from the v3 vector) or a score mapped from the advisory's own severity label. */
  score: number | null;
  severity: Severity | null;
  /** Lowest fixed version above the affected one, when the advisory names one. */
  fixed: string | null;
}

export interface DepData {
  inventory: DepInventory;
  /** key `${ecosystem}:${name}` */
  facts: Record<string, PackageFacts>;
  /** key `${ecosystem}:${name}@${version}`, or `${ecosystem}:${name}@` for an unresolved version. Missing key = not looked up. */
  advisories: Record<string, Advisory[]>;
  report: DependencyReport;
}

/** Minimal fetch: the CLI passes globalThis.fetch, a Worker its own. */
export type FetchLike = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ status: number; ok: boolean; text(): Promise<string> }>;

/** Response cache with a time to live. */
export interface DepCache {
  get(key: string): unknown | undefined;
  set(key: string, value: unknown, ttlMs: number): void;
  flush?(): void;
}

export const TTL = { found: 6 * 3600_000, missing: 10 * 60_000, advisories: 3600_000 };

export function factKey(eco: Ecosystem, name: string): string {
  return `${eco}:${name}`;
}
export function advKey(eco: Ecosystem, name: string, version: string | null): string {
  return `${eco}:${name}@${version ?? ''}`;
}
