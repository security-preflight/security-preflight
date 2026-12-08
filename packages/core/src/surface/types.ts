import type { Evidence, GuardKind, GuardStatus, IdentitySource } from '../schema/types';

export interface GuardInfo {
  status: GuardStatus;
  kinds: GuardKind[];
  identity_source: IdentitySource;
  evidence: Evidence[];
  /** Names of guard functions or checks, for exposure (admin) decisions. */
  names: string[];
  /** Identity headers the guard trusts (x-user-id ...). */
  clientHeaders: string[];
}

export interface CodeRef {
  file: string;
  /** Function id in file, or null when the handler is a block range. */
  fnId: number | null;
  start: number;
  end: number;
  line: number;
}

export interface RouteInfo {
  project: string;
  file: string;
  line: number;
  method: string;
  path: string;
  style: 'hono' | 'itty' | 'raw' | 'pages' | 'table';
  handler: CodeRef | null;
  guard: GuardInfo;
  effects: string[];
  effectEvidence: Record<string, { file: string; line: number }>;
  inputs: string[];
  /** Files and function ids that make up the handler (handler + followed helpers), for rules. */
  bodyRefs: CodeRef[];
}

export function emptyGuard(): GuardInfo {
  return { status: 'none_found', kinds: [], identity_source: 'unknown', evidence: [], names: [], clientHeaders: [] };
}
