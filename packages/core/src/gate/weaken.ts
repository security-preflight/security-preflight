// Switching the gate off unseen and known installers. Pure: the rules are data (data/weaken.json,
// data/known-installers.json); the CLI reads files from disk and passes their text in.

import { PRODUCT } from '../product';
import WEAKEN from './data/weaken.json';
import INSTALLERS from './data/known-installers.json';
import { clean, makeDecision, q } from './messages';
import type { GateDecision } from './types';

export const WEAKEN_DATA = WEAKEN as {
  envVar: string;
  persist: { programs: string[]; launchctl: string; dotnetMethod: string; dotnetPersistentTargets: string[] };
  profiles: string[];
  profileVariables: string[];
  writers: string[];
  inPlaceEditors: Record<string, string[]>;
  removers: string[];
  movers: string[];
  copiers: string[];
  settingsFiles: string[];
  settingsDirs: string[];
  gitHookFiles: string[];
  gitHookDirs: string[];
};

/** A variable that weakens the gate (switches, deadlines, budgets, offline, where state and config live). */
export const ENV_VAR_RE = new RegExp(WEAKEN_DATA.envVar, 'i');
export const ENV_VAR_RE_G = new RegExp(WEAKEN_DATA.envVar, 'gi');

/** The marker line in git hooks and exclude entries that init writes. */
export const GIT_MARK = `# ${PRODUCT.name} hook`;
/** <data dir>/runtime/<version>-<fingerprint>/hook.mjs: the path init writes into every hook entry. */
export const OURS_RE = /[\\/]runtime[\\/]\d+\.\d+\.\d+-[\w-]+[\\/]hook\.mjs/i;

/** Does this text (a settings file, a git hook, an edit's text) carry one of our entries? */
export function hasOurEntries(text: string | null | undefined): boolean {
  if (typeof text !== 'string' || !text) return false;
  return text.includes(GIT_MARK) || OURS_RE.test(text.replace(/\\\\/g, '\\'));
}

const fwd = (p: string) => p.replace(/\\/g, '/').replace(/\/{2,}/g, '/');

export type GuardedKind = 'claude' | 'cursor' | 'githook';

/** Which kind of file holding our entries this path names, by its name alone. */
export function guardedKind(file: string): GuardedKind | null {
  const f = fwd(file).toLowerCase();
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(f)) return 'claude';
  if (/(^|\/)\.cursor\/hooks\.json$/.test(f)) return 'cursor';
  if (/(^|\/)\.git\/hooks\/pre-(commit|push)$/.test(f)) return 'githook';
  return null;
}

/** Our handlers in a settings file, as a stable string (to tell whether a whole-file write changes them). */
function signature(text: string | null, kind: GuardedKind): string {
  if (text === null) return '';
  if (kind === 'githook')
    return text
      .split(/\r?\n/)
      .filter(l => l.includes(GIT_MARK) || /hook\.mjs/i.test(l))
      .join('\n');
  let j: any;
  try {
    j = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return 'invalid';
  }
  const out: string[] = [];
  const hooks = j && typeof j === 'object' ? j.hooks : null;
  if (!hooks || typeof hooks !== 'object') return '';
  for (const ev of Object.keys(hooks).sort()) {
    for (const g of Array.isArray(hooks[ev]) ? hooks[ev] : []) {
      const hs = Array.isArray(g?.hooks) ? g.hooks : [g];
      for (const h of hs)
        if (hasOurEntries(JSON.stringify(h ?? null))) out.push(`${ev}|${g?.matcher ?? ''}|${JSON.stringify(h)}`);
    }
  }
  return out.sort().join('\n');
}

function envKeys(text: string | null): Record<string, string> | null {
  if (text === null) return {};
  try {
    const j = JSON.parse(text.replace(/^\uFEFF/, ''));
    const env = j && typeof j === 'object' && j.env && typeof j.env === 'object' ? j.env : {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(env))
      if (ENV_VAR_RE.test(k) && new RegExp(`^(?:${WEAKEN_DATA.envVar})$`, 'i').test(k))
        out[k.toUpperCase()] = String(v);
    return out;
  } catch {
    return null;
  }
}

export interface SettingsWrite {
  /** As shown in messages (relative to the project when inside one). */
  shown: string;
  kind: GuardedKind;
  /** New text: the whole file for a Write, the replacement text for an Edit. */
  texts: string[];
  /** Replaced text of an Edit (absent for a whole-file write). */
  oldTexts?: string[];
  whole: boolean;
  /** The file on disk now (null when it does not exist). */
  disk: string | null;
}

/** Does this write remove or change our entries, or add a switch-off variable to a Claude Code settings `env` block? */
export function judgeSettingsWrite(w: SettingsWrite): string | null {
  const news = w.texts.filter(t => typeof t === 'string');
  if (w.whole) {
    const next = news.join('');
    if (hasOurEntries(w.disk) && signature(w.disk, w.kind) !== signature(next, w.kind))
      return `it rewrites ${q(w.shown)} without ${PRODUCT.displayName}'s hook entries as they are now`;
    if (w.kind === 'claude') {
      const before = envKeys(w.disk) ?? {};
      const after = envKeys(next);
      if (after === null) {
        const m = next.match(ENV_VAR_RE);
        if (m && !(w.disk ?? '').toUpperCase().includes(m[0].toUpperCase()))
          return `it adds ${m[0].toUpperCase()} to ${q(w.shown)}`;
      } else
        for (const [k, v] of Object.entries(after))
          if (before[k] !== v)
            return `it sets ${k} in the env block of ${q(w.shown)}, which changes the security hooks for every session there`;
    }
    return null;
  }
  const olds = (w.oldTexts ?? []).filter(t => typeof t === 'string');
  if (olds.some(hasOurEntries) && !news.some(hasOurEntries))
    return `the edit removes ${PRODUCT.displayName}'s hook entry from ${q(w.shown)}`;
  if (w.kind === 'claude') {
    const added = news.join('\n').match(ENV_VAR_RE_G) ?? [];
    const had = olds.join('\n').toUpperCase();
    const fresh = added.find(v => !had.includes(v.toUpperCase()));
    if (fresh) return `the edit adds ${fresh.toUpperCase()} to ${q(w.shown)}`;
  }
  return null;
}

// ---------- decisions ----------

/** The ask for every kind of weakening that is not a dismissal or a baseline. */
export function weakenAsk(
  what: 'uninstall' | 'ack' | 'env_persist' | 'settings_change' | 'settings_write',
  detail: string,
  command: string,
): GateDecision {
  const cmd = clean(command, 120);
  const agentWhat: Record<typeof what, string> = {
    uninstall: `\`${cmd}\` removes ${PRODUCT.displayName}'s hooks, which switches the security check off.`,
    ack: `\`${cmd}\` approves dismissed or suppressed findings on the developer's behalf; only the developer may do that.`,
    env_persist: `this command makes a ${PRODUCT.displayName} switch permanent (${detail}), which would weaken or switch off the security check in every later session.`,
    settings_change: `this command deletes, moves or rewrites ${detail}, which holds ${PRODUCT.displayName}'s hooks or data.`,
    settings_write: `this write would weaken the security check: ${detail}.`,
  };
  const userWhat: Record<typeof what, string> = {
    uninstall: `the agent wants to remove the security hooks (${cmd}).`,
    ack: `the agent wants to run ${PRODUCT.cliName} ack, which approves dismissals in your name.`,
    env_persist: `the agent wants to make a setting permanent that weakens the security check (${clean(detail, 80)}).`,
    settings_change: `the agent wants to delete or change ${clean(detail, 90)}, which holds the security hooks.`,
    settings_write: `the agent wants to change the security hooks: ${clean(detail, 120)}.`,
  };
  return makeDecision(
    'weaken',
    'ask',
    [
      `Security Preflight: ${agentWhat[what]} Switching the gate off requires the developer's approval.`,
      `If the developer wants it, they can run the command themselves.`,
    ],
    [`Security Preflight: ${userWhat[what]}`, `Allow?`],
  );
}

// ---------- known installers ----------

interface Installer {
  tool: string;
  host: string;
  path?: string;
  pathPattern?: string;
  doc: string;
  verified: string;
}
const KNOWN: Installer[] = (INSTALLERS as { installers: Installer[] }).installers;

/** The tool whose official install script this exact HTTPS URL is, or null (plain HTTP, another host or path, a query). */
export function knownInstaller(url: string | undefined): string | null {
  if (typeof url !== 'string') return null;
  const m = /^https:\/\/([^/?#\s]+)(\/[^?#\s]*)?$/i.exec(url.trim());
  if (!m) return null;
  const hostPart = m[1];
  if (hostPart.includes('@')) return null;
  const [host, port] = hostPart.toLowerCase().split(':');
  if (port !== undefined && port !== '443') return null;
  const path = m[2] && m[2] !== '' ? m[2] : '/';
  for (const k of KNOWN) {
    if (k.host !== host) continue;
    if (k.path !== undefined && k.path === path) return k.tool;
    if (k.pathPattern && new RegExp(k.pathPattern).test(path)) return k.tool;
  }
  return null;
}
