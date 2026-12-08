// Gate types: harness-neutral events in, one decision object out. No Node-only APIs in core/gate.

export type Ecosystem = 'npm' | 'pypi';

/** One package named on a command line. */
export interface Spec {
  /** As typed (sanitised before it reaches any message). */
  raw: string;
  /** Registry name; null when the spec is not a registry package (git, URL, path) or cannot be read. */
  name: string | null;
  /** Exact version when one is pinned (npm `x@1.2.3`, pip `x==1.2.3`), else null. */
  version: string | null;
  /** Range or tag as typed (`^1`, `latest`, `>=2`), else null. */
  range: string | null;
  source: 'registry' | 'git' | 'url' | 'path';
}

export type Action =
  | {
      kind: 'install';
      manager: string;
      ecosystem: Ecosystem;
      packages: Spec[];
      manifest: boolean;
      cwd: string;
      registry?: string;
      extraIndex?: string[];
      files?: string[];
      global?: boolean;
      unreadable?: boolean;
      ignoreScripts?: boolean;
    }
  | {
      kind: 'run_remote';
      manager: string;
      ecosystem: Ecosystem;
      packages: Spec[];
      cwd: string;
      registry?: string;
      unreadable?: boolean;
    }
  | { kind: 'fetch_exec'; url?: string; host?: string }
  | { kind: 'clone'; url: string; dir?: string }
  | { kind: 'commit'; all: boolean; adds: string[]; cwd: string }
  | { kind: 'push'; remote?: string; refs: string[]; cwd: string; flags: string[] }
  | {
      kind: 'ship';
      tool: string;
      target: 'production' | 'preview' | 'unknown';
      cwd: string;
      config?: string;
      command: string;
    }
  | {
      kind: 'weaken';
      what: WeakenWhat;
      finding?: string;
      reason?: string;
      cwd: string;
      paths?: string[];
      vars?: string[];
    };

/**
 * What an agent does that would weaken the gate: dismiss a finding, write a baseline, remove the hooks
 * (`uninstall`), confirm on the person's behalf (`ack`), make a switch-off variable permanent, or delete, move or
 * rewrite a file that holds our entries (harness settings, git hooks, our data and config folders).
 */
export type WeakenWhat = 'dismiss' | 'baseline_write' | 'uninstall' | 'ack' | 'env_persist' | 'settings_change';

export type GateEvent =
  | { event: 'before_shell'; command: string; cwd: string; dialect?: Dialect; session?: string; mode?: string }
  | {
      event: 'before_write';
      file: string;
      texts: string[];
      cwd: string;
      session?: string;
      mode?: string;
      /** Text an edit replaces (Edit old_string); absent for a whole-file write. */ oldTexts?: string[];
      /** The write replaces the whole file (Write). */ whole?: boolean;
    }
  | { event: 'session_start'; cwd: string; source?: string; session?: string }
  | { event: 'git_pre_commit'; cwd: string }
  | {
      event: 'git_pre_push';
      cwd: string;
      remote?: string;
      url?: string;
      updates: Array<{ localRef: string; localSha: string; remoteRef: string; remoteSha: string }>;
    };

export type Dialect = 'posix' | 'powershell' | 'cmd';

export type GateName = 'install' | 'write' | 'commit' | 'push' | 'ship' | 'session' | 'weaken' | 'none';
export type DecisionKind = 'pass' | 'note' | 'ask' | 'deny';

/** The one decision object (schemas/gate.v1.json). */
export interface GateDecision {
  schema: 'security-preflight.gate/v1';
  gate: GateName;
  decision: DecisionKind;
  /** False when the gate did not run to the end (fail open). */
  ran: boolean;
  incomplete: 'timeout' | 'offline' | 'error' | null;
  ms: number;
  /** What the model reads: at most 25 lines and 2,000 characters. */
  agent_message: string;
  /** What the person sees where the harness can show it: at most 3 lines. */
  user_message: string;
  findings: string[];
  packages: Array<{ ecosystem: Ecosystem; name: string; version: string | null; verdict: string; rules: string[] }>;
}

export const GATE_SCHEMA = 'security-preflight.gate/v1' as const;
