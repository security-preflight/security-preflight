// Gate settings and state on disk. Gate switches live only in the user's config and the environment; a cloned
// repository's project config is untrusted input: it may tighten the gate, never loosen it.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { PRODUCT } from '../../../core/src/product';
import { stripJsonc } from '../../../core/src/util/jsonc';
import type { Severity } from '../../../core/src/schema/types';
import { newState, type ProjectState } from '../../../core/src/gate/state';
import { configDir, readJson, stateFile, writeAtomic, type Env, realEnv } from './paths';

export type PushMode = 'default-branch' | 'always' | 'never';
export const GATES = ['install', 'write', 'commit', 'ship', 'push', 'session'] as const;
export type GateKey = (typeof GATES)[number];

export interface GateSettings {
  on: Record<GateKey, boolean>;
  push: PushMode;
  failOn: Severity;
  productionBranches: string[];
  /** Notes about project config keys that were ignored (shown once per project). */
  ignored: string[];
  /** Rule-level suppressions from the project config (install gate; never DEP001, DEP002, DEP010). */
  suppressedRules: Set<string>;
}

const SEV: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s: Severity) => SEV.indexOf(s);

function off(v: unknown): boolean {
  return v === false || v === 'off' || v === 'never' || v === 0 || v === 'false';
}

export function userConfigFile(env: Env = realEnv()): string {
  return path.join(configDir(env), 'config.json');
}

export function loadSettings(root: string | null, env: Env = realEnv()): GateSettings {
  const s: GateSettings = {
    on: { install: true, write: true, commit: true, ship: true, push: true, session: true },
    push: 'default-branch',
    failOn: 'high',
    productionBranches: ['production', 'prod'],
    ignored: [],
    suppressedRules: new Set(),
  };
  const user = readJson<any>(userConfigFile(env)) ?? {};
  const g = user.gates ?? user.gate ?? {};
  for (const k of GATES) if (off(g[k])) s.on[k] = false;
  if (g.push === 'always' || g.push === 'never' || g.push === 'default-branch') s.push = g.push;
  if (g.push === 'never') s.on.push = false;
  if (SEV.includes(user.failOn)) s.failOn = user.failOn;
  if (Array.isArray(user.productionBranches))
    s.productionBranches = user.productionBranches.filter((x: unknown) => typeof x === 'string').slice(0, 20);
  // environment (user level)
  const v = env.vars;
  if (off(v.SECURITY_PREFLIGHT_GATE)) for (const k of GATES) s.on[k] = false;
  for (const k of GATES) if (off(v[`SECURITY_PREFLIGHT_GATE_${k.toUpperCase()}`])) s.on[k] = false;
  if (v.SECURITY_PREFLIGHT_GATE_PUSH === 'always') s.push = 'always';
  // project config: tighten only
  if (root) {
    let pc: any = null;
    try {
      pc = JSON.parse(stripJsonc(fs.readFileSync(path.join(root, PRODUCT.configFile), 'utf8')));
    } catch {
      pc = null;
    }
    if (pc && typeof pc === 'object') {
      const pg = pc.gates ?? pc.gate;
      if (pg && typeof pg === 'object') {
        for (const k of Object.keys(pg)) {
          if (k === 'push' && pg.push === 'always') {
            s.push = 'always';
            continue;
          }
          s.ignored.push(`gate.${k}`);
        }
      } else if (pg !== undefined) s.ignored.push('gate');
      for (const k of ['budgets', 'budget', 'deadline', 'deadlines', 'timeout', 'network'])
        if (k in pc) s.ignored.push(k);
      if (SEV.includes(pc.failOn)) {
        if (rank(pc.failOn) < rank(s.failOn)) s.failOn = pc.failOn;
        else if (pc.failOn !== s.failOn) s.ignored.push('failOn');
      }
      for (const i of Array.isArray(pc.ignore) ? pc.ignore : []) {
        if (
          i &&
          typeof i.rule === 'string' &&
          /^DEP\d+$/.test(i.rule) &&
          typeof i.reason === 'string' &&
          i.reason.trim() &&
          !i.finding &&
          !i.paths?.length
        ) {
          if (['DEP001', 'DEP002', 'DEP010'].includes(i.rule)) {
            s.ignored.push(`ignore ${i.rule}`);
            continue;
          }
          s.suppressedRules.add(i.rule);
        }
      }
    }
  }
  return s;
}

export function loadState(root: string, env?: Env): ProjectState | null {
  const st = readJson<ProjectState>(stateFile(root, env));
  return st && st.v === 1 && typeof st.root === 'string' ? st : null;
}

export function loadOrNewState(root: string, now: Date, env?: Env): ProjectState {
  return loadState(root, env) ?? newState(root, now);
}

export function saveState(st: ProjectState, env?: Env): void {
  writeAtomic(stateFile(st.root, env), JSON.stringify(st));
}
