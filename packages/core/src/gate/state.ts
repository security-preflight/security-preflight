// Per-project gate state. Kept per user, outside the project (the CLI stores it under the data directory);
// core only defines its shape and pure updates.

import type { Finding, Severity } from '../schema/types';

export interface FindingRef {
  id: string;
  rule: string;
  title: string;
  severity: Severity;
  status: 'confirmed' | 'needs_review';
  blocking: boolean;
  file: string;
  line: number;
  project: string;
  scope: 'project' | 'repo';
}

export interface ProjectState {
  v: 1;
  root: string;
  created: string;
  /** Gate-blocking findings the project already had. Undefined until the first ship or push gate. */
  known?: Record<string, { rule: string; severity: Severity; at: string }>;
  /** Rule ids that existed when the known list was made: findings of later rules are added as known once. */
  knownRules?: string[];
  /** The last complete ship or push scan. */
  lastScan?: {
    at: string;
    blocking: FindingRef[];
    reviewsSeen: string[];
    /** Known findings at high or above (they do not block). */ highOrAbove: { critical: number; high: number };
    /** New gate-blocking findings still open at this check; when absent, they are worked out from the known list. */ open?: string[];
  };
  /** The last complete dependency check (registry lookups) and the dependency findings that block. */
  depCheck?: { at: string; digest: string; blocking: FindingRef[]; ids: string[] };
  /** Digests of what can weaken the gate: project config ignores, baseline, inline suppressions (safety net). */
  digests?: { config: string; baseline: string; inline: number; at: string };
  /** Last time the gate asked the person about a weakening (resolve, baseline, config edit). */
  weakenAskAt?: string;
  /** Resolve commands the gate saw recently (the resolve command records `by: agent` for these). */
  pendingDismiss?: Array<{ id: string; at: string }>;
  /** git hooks cannot ask: a weakening blocks pushes until `security-preflight ack` is run in a terminal. */
  pendingAck?: { at: string; what: string[] } | null;
  /** One-time notes already given (key -> ISO time). */
  notes?: Record<string, string>;
  /** Incomplete-check notes given per session (session id -> reasons), so each is said at most once per session. */
  sessionNotes?: Record<string, string[]>;
  /** The session intro was shown. */
  introShown?: string;
}

export function newState(root: string, now: Date): ProjectState {
  return { v: 1, root, created: now.toISOString() };
}

export function refOf(f: Finding): FindingRef {
  return {
    id: f.id,
    rule: f.rule,
    title: f.title.slice(0, 160),
    severity: f.severity,
    status: f.status,
    blocking: !!f.blocking,
    file: f.location.file,
    line: f.location.startLine,
    project: f.project,
    scope: f.scope ?? 'project',
  };
}

/** Say an incomplete-check note at most once per session per reason (keeps the last 50 sessions). */
export function noteOncePerSession(state: ProjectState, session: string | undefined, reason: string): boolean {
  const key = session || 'no-session';
  state.sessionNotes ??= {};
  const list = state.sessionNotes[key] ?? [];
  if (list.includes(reason)) return false;
  state.sessionNotes[key] = [...list, reason];
  const keys = Object.keys(state.sessionNotes);
  if (keys.length > 50) for (const k of keys.slice(0, keys.length - 50)) delete state.sessionNotes[k];
  return true;
}

/** A one-time note per key; true the first time. */
export function noteOnce(state: ProjectState, key: string, now: Date): boolean {
  state.notes ??= {};
  if (state.notes[key]) return false;
  state.notes[key] = now.toISOString();
  return true;
}
