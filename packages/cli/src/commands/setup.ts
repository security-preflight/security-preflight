// `init`, `doctor`, `uninstall`. Everything works on an injected environment (home, data dir, platform, cwd),
// so tests run against temporary folders. The real home is used only when a person runs the command.
//
// Claude Code (https://code.claude.com/docs/en/hooks and /settings): user hooks in ~/.claude/settings.json,
// personal project hooks in .claude/settings.local.json; event -> [{ matcher, hooks: [{ type: "command", command, args,
// timeout }] }]; with `args`, `command` is spawned directly (exec form, no shell). Matchers: "Bash|PowerShell" (Bash also
// covers Monitor), "Write|Edit|NotebookEdit". Cursor (cursor.com/docs/hooks): ~/.cursor/hooks.json and
// <project>/.cursor/hooks.json, { "version": 1, "hooks": { "<event>": [{ "command", "timeout" }] } }; on Windows the
// command runs through PowerShell.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { PRODUCT } from '../../../core/src/product';
import { plural } from '../../../core/src/util/plural';
import { ENGINE_FINGERPRINT } from '../../../core/src/cache';
import { stripJsonc } from '../../../core/src/util/jsonc';
import {
  canonicalPath,
  dataDir,
  hasProjectMarker,
  isProjectRoot,
  projectRoot,
  readJson,
  realEnv,
  writeAtomic,
  type Env,
} from '../gate/paths';
import { GIT_MARK as CORE_GIT_MARK } from '../../../core/src/gate/weaken';
import { type Args, str } from '../args';

export interface SetupEnv extends Env {
  cwd: string;
  /** Absolute path of the Node binary running this. */
  nodePath: string;
  /** Folder holding the bundle (hook.mjs, security-preflight.mjs, chunks). */
  distDir: string;
  now: Date;
}

export function realSetupEnv(): SetupEnv {
  return {
    ...realEnv(),
    cwd: canonicalPath(process.cwd()),
    nodePath: process.execPath,
    distDir: path.dirname(fileURLToPath(import.meta.url)),
    now: new Date(),
  };
}

type Agent = 'claude' | 'cursor';
type Scope = 'user' | 'project';

export interface FileChange {
  file: string;
  action: 'create' | 'update' | 'unchanged' | 'delete' | 'print';
  what: string;
  before: string | null;
  after: string | null;
  note?: string;
}
export interface Plan {
  runtime: { from: string; to: string; files: string[]; exists: boolean };
  node: { path: string; reason: string };
  changes: FileChange[];
  notes: string[];
}

const MARK_START = `<!-- ${PRODUCT.name}:start -->`;
const MARK_END = `<!-- ${PRODUCT.name}:end -->`;
const GIT_MARK = CORE_GIT_MARK;
/** Said wherever Cursor hooks are offered or found. */
const CURSOR_EXPERIMENTAL =
  'Cursor hooks are experimental: built to the documented hook contract, not yet run in a real Cursor.';
/** The built-in test name doctor sends through each hook: answered without the network, never a made-up name. */
export const DOCTOR_PROBE = `${PRODUCT.name}-test-missing`;

function exists(p: string): boolean {
  try {
    fs.statSync(p);
    return true;
  } catch {
    return false;
  }
}
function readText(p: string): string | null {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}
const fwd = (p: string) => p.replace(/\\/g, '/');

export function runtimeDir(env: SetupEnv): string {
  return path.join(
    dataDir(env),
    'runtime',
    `${PRODUCT.version}-${ENGINE_FINGERPRINT.replace(/[^\w-]/g, '').slice(0, 16)}`,
  );
}
function manifestFile(env: SetupEnv): string {
  return path.join(dataDir(env), 'installed.json');
}

/** The Node binary's absolute path when it lives somewhere stable; plain `node` (PATH) when it is a version-manager or temporary location. */
export function nodeChoice(env: SetupEnv): { path: string; reason: string } {
  const p = fwd(env.nodePath).toLowerCase();
  if (/fnm_multishells|\/temp\/|\/tmp\/|\/_npx\/|volta\/tools\/image|\.volta\/bin|\/shims\//.test(p))
    return {
      path: 'node',
      reason: 'the running Node is in a temporary or version-manager location; hooks call node from PATH',
    };
  return { path: env.nodePath, reason: 'absolute path of the running Node binary' };
}

/** <data dir>/runtime/<version>-<fingerprint>/hook.mjs: the path init writes into every hook entry. */
const OURS = /\/runtime\/\d+\.\d+\.\d+-[\w-]+\/hook\.mjs/i;

/** Is this hook handler ours? Recognised by the runtime path in its arguments or command. */
export function isOurs(h: any): boolean {
  const text = fwd(
    [h?.command, ...(Array.isArray(h?.args) ? h.args : [])].filter(x => typeof x === 'string').join(' '),
  ).toLowerCase();
  return OURS.test(text);
}

// ---------- Claude Code ----------

function claudeFile(env: SetupEnv, scope: Scope, root: string): string {
  return scope === 'user'
    ? path.join(env.home, '.claude', 'settings.json')
    : path.join(root, '.claude', 'settings.local.json');
}

export function claudeEntries(node: string, hook: string): Record<string, any[]> {
  const h = (timeout: number) => ({ type: 'command', command: node, args: [hook, 'claude'], timeout });
  return {
    PreToolUse: [
      { matcher: 'Bash|PowerShell', hooks: [h(30)] },
      { matcher: 'Write|Edit|NotebookEdit', hooks: [h(10)] },
    ],
    SessionStart: [{ hooks: [h(10)] }],
  };
}

/** Remove our handlers from a Claude Code settings object (groups left empty by that are dropped). */
function claudeStrip(j: any): any {
  if (!j || typeof j !== 'object' || !j.hooks || typeof j.hooks !== 'object') return j;
  for (const ev of Object.keys(j.hooks)) {
    const groups = Array.isArray(j.hooks[ev]) ? j.hooks[ev] : [];
    const kept: any[] = [];
    for (const g of groups) {
      if (!g || !Array.isArray(g.hooks)) {
        kept.push(g);
        continue;
      }
      const hooks = g.hooks.filter((h: any) => !isOurs(h));
      if (hooks.length === g.hooks.length) kept.push(g);
      else if (hooks.length) kept.push({ ...g, hooks });
    }
    if (kept.length) j.hooks[ev] = kept;
    else delete j.hooks[ev];
  }
  if (!Object.keys(j.hooks).length) delete j.hooks;
  return j;
}

function parseJsonFile(text: string | null): { ok: boolean; value: any } {
  if (text === null) return { ok: true, value: {} };
  if (!text.trim()) return { ok: true, value: {} };
  try {
    const v = JSON.parse(stripJsonc(text.replace(/^\uFEFF/, '')));
    return { ok: !!v && typeof v === 'object' && !Array.isArray(v), value: v };
  } catch {
    return { ok: false, value: null };
  }
}

function claudeChange(file: string, node: string, hook: string): FileChange {
  const before = readText(file);
  const parsed = parseJsonFile(before);
  if (!parsed.ok)
    return {
      file,
      action: 'print',
      what: 'Claude Code hooks',
      before,
      after: null,
      note: `${file} is not valid JSON; not changed. Add these entries by hand: ${JSON.stringify({ hooks: claudeEntries(node, hook) })}`,
    };
  const j = claudeStrip(structuredClone(parsed.value));
  j.hooks = j.hooks ?? {};
  for (const [ev, groups] of Object.entries(claudeEntries(node, hook)))
    j.hooks[ev] = [...(Array.isArray(j.hooks[ev]) ? j.hooks[ev] : []), ...groups];
  const after = JSON.stringify(j, null, 2) + '\n';
  return {
    file,
    action: before === null ? 'create' : sameJson(before, after) ? 'unchanged' : 'update',
    what: 'Claude Code hooks (PreToolUse Bash|PowerShell 30 s, PreToolUse Write|Edit|NotebookEdit 10 s, SessionStart 10 s)',
    before,
    after,
  };
}

function sameJson(a: string, b: string): boolean {
  try {
    return JSON.stringify(JSON.parse(stripJsonc(a))) === JSON.stringify(JSON.parse(b));
  } catch {
    return false;
  }
}

// ---------- Cursor ----------

function cursorFile(env: SetupEnv, scope: Scope, root: string): string {
  return scope === 'user' ? path.join(env.home, '.cursor', 'hooks.json') : path.join(root, '.cursor', 'hooks.json');
}

export function cursorCommand(env: SetupEnv, node: string, hook: string, event: string): string {
  // Cursor runs hook commands through PowerShell on Windows: an exe path in quotes needs the call operator
  if (env.platform === 'win32') return `& ${node === 'node' ? 'node' : `"${node}"`} "${hook}" cursor ${event}`;
  return `${node === 'node' ? 'node' : `"${node}"`} "${hook}" cursor ${event}`;
}

function cursorStrip(j: any): any {
  if (!j || typeof j !== 'object' || !j.hooks || typeof j.hooks !== 'object') return j;
  for (const ev of Object.keys(j.hooks)) {
    const list = Array.isArray(j.hooks[ev]) ? j.hooks[ev].filter((h: any) => !isOurs(h)) : j.hooks[ev];
    if (Array.isArray(list) && !list.length) delete j.hooks[ev];
    else j.hooks[ev] = list;
  }
  return j;
}

function cursorChange(env: SetupEnv, file: string, node: string, hook: string): FileChange {
  const before = readText(file);
  const parsed = parseJsonFile(before);
  const entries = {
    beforeShellExecution: [{ command: cursorCommand(env, node, hook, 'beforeShellExecution'), timeout: 30 }],
    sessionStart: [{ command: cursorCommand(env, node, hook, 'sessionStart'), timeout: 10 }],
  };
  if (!parsed.ok)
    return {
      file,
      action: 'print',
      what: 'Cursor hooks',
      before,
      after: null,
      note: `${file} is not valid JSON; not changed. Add by hand: ${JSON.stringify({ version: 1, hooks: entries })}`,
    };
  const j = cursorStrip(structuredClone(parsed.value));
  if (j.version === undefined) j.version = 1;
  j.hooks = j.hooks ?? {};
  for (const [ev, list] of Object.entries(entries))
    j.hooks[ev] = [...(Array.isArray(j.hooks[ev]) ? j.hooks[ev] : []), ...list];
  const after = JSON.stringify(j, null, 2) + '\n';
  return {
    file,
    action: before === null ? 'create' : sameJson(before, after) ? 'unchanged' : 'update',
    what: 'Cursor hooks (beforeShellExecution 30 s, sessionStart 10 s)',
    before,
    after,
  };
}

// ---------- git hooks, AGENTS.md, exclude ----------

/** The injected environment's variables, for git (set by planInit and planUninstall). */
let gitVars: NodeJS.ProcessEnv = process.env;

function git(args: string[], cwd: string): string | null {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', windowsHide: true, timeout: 5000, env: gitVars });
  return r.status === 0 ? r.stdout.trim() : null;
}

function gitHookScript(node: string, hook: string, name: string): string {
  return `#!/bin/sh\n${GIT_MARK} (added by \`${PRODUCT.cliName} init --git-hooks\`; removed by \`${PRODUCT.cliName} uninstall\`)\n${node === 'node' ? 'node' : `"${fwd(node)}"`} "${fwd(hook)}" git ${name} "$@"\n`;
}

function gitHookChanges(root: string, node: string, hook: string, notes: string[]): FileChange[] {
  const out: FileChange[] = [];
  if (git(['rev-parse', '--git-dir'], root) === null) {
    notes.push('--git-hooks: not a git repository; no git hooks added.');
    return out;
  }
  const hooksPath = git(['config', '--get', 'core.hooksPath'], root);
  const managers = [
    ['.husky', 'husky'],
    ['lefthook.yml', 'lefthook'],
    ['.lefthook.yml', 'lefthook'],
    ['lefthook.yaml', 'lefthook'],
    ['.pre-commit-config.yaml', 'the pre-commit framework'],
  ].filter(([f]) => exists(path.join(root, f)));
  const snippet = (name: string) => `${node === 'node' ? 'node' : `"${fwd(node)}"`} "${fwd(hook)}" git ${name}`;
  if (hooksPath || managers.length) {
    const who = managers.length ? managers[0][1] : `core.hooksPath (${hooksPath})`;
    out.push({
      file: `(${who})`,
      action: 'print',
      what: 'git hooks',
      before: null,
      after: null,
      note: `This repository manages git hooks with ${who}; not edited. Add to its pre-commit hook: ${snippet('pre-commit')} ; and to its pre-push hook: ${snippet('pre-push')} "$@" (pre-push reads its refs on stdin).`,
    });
    return out;
  }
  const dir = git(['rev-parse', '--git-path', 'hooks'], root);
  if (!dir) return out;
  const hooksDir = path.resolve(root, dir);
  for (const name of ['pre-commit', 'pre-push']) {
    const file = path.join(hooksDir, name);
    const before = readText(file);
    const after = gitHookScript(node, hook, name);
    if (before !== null && !before.includes(GIT_MARK)) {
      out.push({
        file,
        action: 'print',
        what: `git ${name} hook`,
        before,
        after: null,
        note: `${file} exists and is not ours; not changed. Add this line to it: ${snippet(name)}${name === 'pre-push' ? ' "$@"' : ''}`,
      });
      continue;
    }
    out.push({
      file,
      action: before === null ? 'create' : before === after ? 'unchanged' : 'update',
      what: `git ${name} hook`,
      before,
      after,
    });
  }
  return out;
}

export function agentsSection(): string {
  return [
    MARK_START,
    `## ${PRODUCT.displayName}`,
    `Installs, commits, pushes to the default branch and deploys are checked by a hook; it blocks only new findings.`,
    `Before deploying, or after adding dependencies, run \`${PRODUCT.cliName} scan\`. Check a new package name with \`${PRODUCT.cliName} packages npm:<name>\`.`,
    `Answer a blocking review once: fix it, or \`${PRODUCT.cliName} resolve <id> --dismiss "<what makes it safe>"\` (the developer approves).`,
    MARK_END,
  ].join('\n');
}

function agentsChange(root: string): FileChange {
  const agents = path.join(root, 'AGENTS.md');
  const claude = path.join(root, 'CLAUDE.md');
  const file = !exists(agents) && exists(claude) ? claude : agents;
  const before = readText(file);
  const section = agentsSection();
  let after: string;
  if (before === null) after = section + '\n';
  else if (before.includes(MARK_START) && before.includes(MARK_END))
    after =
      before.slice(0, before.indexOf(MARK_START)) + section + before.slice(before.indexOf(MARK_END) + MARK_END.length);
  else after = before.replace(/\s*$/, '') + '\n\n' + section + '\n';
  return {
    file,
    action: before === null ? 'create' : before === after ? 'unchanged' : 'update',
    what: `${path.basename(file)} section`,
    before,
    after,
  };
}

/** .claude/settings.local.json must stay out of git: add it to .git/info/exclude when nothing ignores it yet. */
function excludeChange(root: string, rel: string): FileChange | null {
  if (git(['rev-parse', '--git-dir'], root) === null) return null;
  const r = spawnSync('git', ['check-ignore', '-q', '--', rel], {
    cwd: root,
    windowsHide: true,
    timeout: 5000,
    env: gitVars,
  });
  if (r.status === 0) return null;
  const p = git(['rev-parse', '--git-path', 'info/exclude'], root);
  if (!p) return null;
  const file = path.resolve(root, p);
  const before = readText(file);
  // git ignore files have no trailing comments: the marker is a comment line of its own, just above the pattern
  const block = `${GIT_MARK}\n/${rel}`;
  if (before?.includes(block)) return null;
  return {
    file,
    action: before === null ? 'create' : 'update',
    what: `git exclude for ${rel}`,
    before,
    after: (before ?? '').replace(/\s*$/, before ? '\n' : '') + block + '\n',
  };
}

// ---------- plan, apply ----------

export interface InitOptions {
  agents: Agent[] | 'auto';
  scope: Scope;
  gitHooks: boolean;
  agentsMd: boolean;
}

/** Is a program on PATH (looked up, never run)? */
function onPath(env: SetupEnv, name: string): boolean {
  const pathVar = Object.entries(env.vars).find(([k]) => k.toLowerCase() === 'path')?.[1] ?? '';
  const exts = env.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  return pathVar
    .split(env.platform === 'win32' ? ';' : ':')
    .filter(Boolean)
    .some(d => exts.some(e => exists(path.join(d, name + e))));
}

/** Harnesses found on this machine. `auto` installs Claude Code only; Cursor needs --agent cursor. */
export function detectAgents(env: SetupEnv, root: string): { claude: boolean; cursor: boolean } {
  return {
    claude: exists(path.join(env.home, '.claude')) || exists(path.join(root, '.claude')) || onPath(env, 'claude'),
    cursor: exists(path.join(env.home, '.cursor')) || exists(path.join(root, '.cursor')),
  };
}

export function planInit(opts: InitOptions, env: SetupEnv): Plan {
  gitVars = env.vars;
  const root = projectRoot(env.cwd);
  const notes: string[] = [];
  const rt = runtimeDir(env);
  const files = fs.existsSync(env.distDir) ? fs.readdirSync(env.distDir).filter(f => /\.(mjs|json)$/.test(f)) : [];
  if (!files.includes('hook.mjs'))
    notes.push(`no hook.mjs next to this ${PRODUCT.cliName} (${env.distDir}); run it from the built package.`);
  const node = nodeChoice(env);
  const hook = path.join(rt, 'hook.mjs');
  const found = opts.agents === 'auto' ? detectAgents(env, root) : null;
  const agents: Agent[] = found ? (found.claude ? ['claude'] : []) : (opts.agents as Agent[]);
  const changes: FileChange[] = [];
  if (found && !found.claude)
    notes.push(
      `Claude Code was not found. Use --agent claude to install its hooks anyway, --agents-md for an AGENTS.md section, --git-hooks for git hooks.`,
    );
  if (found?.cursor)
    notes.push(`Cursor was found but not set up: ${CURSOR_EXPERIMENTAL} Install them with --agent cursor.`);
  for (const a of agents) {
    if (a === 'claude') {
      const file = claudeFile(env, opts.scope, root);
      changes.push(claudeChange(file, node.path, hook));
      if (opts.scope === 'project') {
        const ex = excludeChange(root, '.claude/settings.local.json');
        if (ex) changes.push(ex);
      }
    } else {
      const file = cursorFile(env, opts.scope, root);
      if (opts.scope === 'project' && git(['ls-files', '--error-unmatch', '--', '.cursor/hooks.json'], root) !== null) {
        changes.push({
          file,
          action: 'print',
          what: 'Cursor hooks',
          before: readText(file),
          after: null,
          note: `${file} is tracked by git (a team file); not changed. Use --scope user, or add the entries by hand.`,
        });
      } else {
        changes.push(cursorChange(env, file, node.path, hook));
        if (opts.scope === 'project') {
          const ex = excludeChange(root, '.cursor/hooks.json');
          if (ex) changes.push(ex);
        }
      }
      notes.push(
        `${CURSOR_EXPERIMENTAL} The write guard is not installed there (the field names of its preToolUse Write input are not documented), and notes are not shown in Cursor shell hooks (no context-only answer).`,
      );
    }
  }
  if (opts.gitHooks) changes.push(...gitHookChanges(root, node.path, hook, notes));
  if (opts.agentsMd) changes.push(agentsChange(root));
  return {
    runtime: { from: env.distDir, to: rt, files, exists: exists(path.join(rt, 'hook.mjs')) },
    node,
    changes,
    notes,
  };
}

interface Installed {
  file: string;
  created: boolean;
  kind: string;
  at: string;
}

export function applyPlan(plan: Plan, env: SetupEnv): { written: string[]; backups: string[] } {
  const written: string[] = [];
  const backups: string[] = [];
  // the runtime: a copy of the bundle, so hooks never depend on npx or a package cache
  if (!plan.runtime.files.includes('hook.mjs')) throw new Error(`cannot install: no hook.mjs in ${plan.runtime.from}`);
  fs.mkdirSync(plan.runtime.to, { recursive: true });
  for (const f of plan.runtime.files) fs.copyFileSync(path.join(plan.runtime.from, f), path.join(plan.runtime.to, f));
  const stamp = env.now.toISOString().replace(/[:.]/g, '-');
  const manifest = readJson<{ entries: Installed[] }>(manifestFile(env)) ?? { entries: [] };
  for (const c of plan.changes) {
    if (c.action !== 'create' && c.action !== 'update') continue;
    if (c.before !== null) {
      const b = path.join(
        dataDir(env),
        'backups',
        stamp,
        createHash('sha1').update(c.file).digest('hex').slice(0, 10) + '-' + path.basename(c.file),
      );
      fs.mkdirSync(path.dirname(b), { recursive: true });
      fs.writeFileSync(b, c.before);
      backups.push(b);
    }
    fs.mkdirSync(path.dirname(c.file), { recursive: true });
    if (!writeAtomic(c.file, c.after!)) throw new Error(`could not write ${c.file}`);
    if (/[\\/]hooks[\\/]pre-(commit|push)$/.test(c.file)) {
      try {
        fs.chmodSync(c.file, 0o755);
      } catch {
        /* windows */
      }
    }
    written.push(c.file);
    if (!manifest.entries.some(e => canonicalPath(e.file) === canonicalPath(c.file)))
      manifest.entries.push({ file: c.file, created: c.action === 'create', kind: c.what, at: env.now.toISOString() });
  }
  writeAtomic(manifestFile(env), JSON.stringify(manifest, null, 2));
  return { written, backups };
}

// ---------- uninstall ----------

export function planUninstall(env: SetupEnv, scope: Scope | 'all'): FileChange[] {
  gitVars = env.vars;
  const root = projectRoot(env.cwd);
  const manifest = readJson<{ entries: Installed[] }>(manifestFile(env)) ?? { entries: [] };
  // Files are told apart by their canonical path, whichever spelling init recorded them under, so each is planned once
  // and in its own scope. They are read and named by a spelling that keeps their names (a linked folder may not).
  const created = new Set(manifest.entries.filter(e => e.created).map(e => canonicalPath(e.file)));
  const candidates = new Map<string, string>();
  for (const e of manifest.entries)
    if (!candidates.has(canonicalPath(e.file))) candidates.set(canonicalPath(e.file), e.file);
  const here = (f: string) => candidates.set(canonicalPath(f), f);
  if (scope !== 'project') {
    here(claudeFile(env, 'user', root));
    here(cursorFile(env, 'user', root));
  }
  if (scope !== 'user') {
    here(claudeFile(env, 'project', root));
    here(cursorFile(env, 'project', root));
  }
  const userFiles = new Set([claudeFile(env, 'user', root), cursorFile(env, 'user', root)].map(canonicalPath));
  const out: FileChange[] = [];
  for (const [key, file] of candidates) {
    if (scope === 'user' && !userFiles.has(key)) continue;
    if (scope === 'project' && userFiles.has(key)) continue;
    const before = readText(file);
    if (before === null) continue;
    let after: string | null = before;
    if (/[\\/]hooks[\\/]pre-(commit|push)$/.test(file)) after = before.includes(GIT_MARK) ? null : before;
    else if (/AGENTS\.md$|CLAUDE\.md$/.test(file)) {
      const i = before.indexOf(MARK_START),
        k = before.indexOf(MARK_END);
      if (i >= 0 && k > i) {
        after = (
          before.slice(0, i).replace(/\s*$/, '') +
          '\n' +
          before.slice(k + MARK_END.length).replace(/^\s*/, '')
        ).replace(/^\s+$/, '');
        if (!after.trim()) after = created.has(key) ? null : '';
      }
    } else if (/[\\/]exclude$/.test(file)) {
      const ls = before.split('\n');
      after = ls.filter((l, i) => !l.includes(GIT_MARK) && !(i > 0 && ls[i - 1].includes(GIT_MARK))).join('\n');
      if (!after.trim() && created.has(key)) after = null;
    } else if (/\.json$/.test(file)) {
      const p = parseJsonFile(before);
      if (!p.ok) continue;
      const j = /hooks\.json$/.test(file)
        ? cursorStrip(structuredClone(p.value))
        : claudeStrip(structuredClone(p.value));
      if (/hooks\.json$/.test(file) && j.hooks && !Object.keys(j.hooks).length) delete j.hooks;
      const rest = Object.keys(j).filter(k => !(k === 'version' && /hooks\.json$/.test(file) && !j.hooks));
      after = !rest.length && created.has(key) ? null : JSON.stringify(j, null, 2) + '\n';
      if (after !== null && sameJson(before, after)) after = before;
    }
    if (after === before) continue;
    out.push({
      file,
      action: after === null ? 'delete' : 'update',
      what: 'remove Security Preflight entries',
      before,
      after,
    });
  }
  return out;
}

export function applyUninstall(changes: FileChange[], env: SetupEnv, purge: boolean): void {
  for (const c of changes) {
    if (c.action === 'delete') {
      try {
        fs.unlinkSync(c.file);
      } catch {
        /* gone */
      }
    } else if (c.action === 'update' && c.after !== null) writeAtomic(c.file, c.after);
  }
  const mf = manifestFile(env);
  const manifest = readJson<{ entries: Installed[] }>(mf);
  if (manifest) {
    const touched = new Set(changes.map(c => canonicalPath(c.file)));
    manifest.entries = manifest.entries.filter(
      e => !touched.has(canonicalPath(e.file)) && exists(e.file) && hasOurs(e.file),
    );
    writeAtomic(mf, JSON.stringify(manifest, null, 2));
  }
  if (purge)
    for (const d of ['state', 'runtime', 'backups', 'installed.json']) {
      try {
        fs.rmSync(path.join(dataDir(env), d), { recursive: true, force: true });
      } catch {
        /* in use */
      }
    }
}

function hasOurs(file: string): boolean {
  const t = readText(file) ?? '';
  return t.includes(GIT_MARK) || t.includes(MARK_START) || OURS.test(fwd(t).replace(/\/{2,}/g, '/'));
}

// ---------- doctor ----------

export interface DoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
  ms?: number;
}

function ourHandlers(file: string): Array<{ cmd: string; args: string[]; hookPath: string | null; event: string }> {
  const p = parseJsonFile(readText(file));
  const out: Array<{ cmd: string; args: string[]; hookPath: string | null; event: string }> = [];
  if (!p.ok || !p.value?.hooks) return out;
  for (const [ev, list] of Object.entries<any>(p.value.hooks)) {
    for (const g of Array.isArray(list) ? list : []) {
      const hs = Array.isArray(g?.hooks) ? g.hooks : [g];
      for (const h of hs) {
        if (!isOurs(h)) continue;
        const args: string[] = Array.isArray(h.args) ? h.args : [];
        const m = /"([^"]*hook\.mjs)"/.exec(String(h.command ?? ''));
        out.push({
          cmd: String(h.command ?? ''),
          args,
          hookPath: args.find(a => /hook\.mjs$/.test(a)) ?? m?.[1] ?? null,
          event: ev,
        });
      }
    }
  }
  return out;
}

export function doctor(env: SetupEnv, opts: { selfTest: boolean } = { selfTest: true }): DoctorCheck[] {
  const root = projectRoot(env.cwd);
  const checks: DoctorCheck[] = [];
  const major = Number(process.versions.node.split('.')[0]);
  checks.push({
    name: 'node',
    ok: major >= 20,
    detail: `Node ${process.versions.node}${major >= 20 ? '' : ' (20 or later needed)'}`,
  });
  const files: Array<[string, string]> = [
    ['Claude Code (user)', claudeFile(env, 'user', root)],
    ['Claude Code (project)', claudeFile(env, 'project', root)],
    ['Cursor (user)', cursorFile(env, 'user', root)],
    ['Cursor (project)', cursorFile(env, 'project', root)],
  ];
  const installs: Array<{ label: string; hookPath: string; node: string }> = [];
  for (const [label, file] of files) {
    const hs = ourHandlers(file);
    if (!hs.length) continue;
    const paths = [...new Set(hs.map(h => h.hookPath).filter((x): x is string => !!x))];
    for (const hp of paths) {
      const ok = exists(hp);
      checks.push({
        name: `${label} hooks`,
        ok,
        detail:
          (ok
            ? `${hs.length} entr${hs.length === 1 ? 'y' : 'ies'} in ${file}, runtime ${hp}`
            : `runtime missing: ${hp} (entries in ${file}); run \`${PRODUCT.cliName} init\` again`) +
          (label.startsWith('Cursor') ? ` (${CURSOR_EXPERIMENTAL})` : ''),
      });
      const node = hs[0].args.length ? hs[0].cmd : (/^&?\s*"([^"]+)"/.exec(hs[0].cmd)?.[1] ?? 'node');
      if (ok) installs.push({ label, hookPath: hp, node });
    }
  }
  const claudeInstalls = installs.filter(i => i.label.startsWith('Claude')).length;
  const cursorInstalls = installs.filter(i => i.label.startsWith('Cursor')).length;
  if (claudeInstalls > 1 || cursorInstalls > 1)
    checks.push({
      name: 'duplicates',
      ok: false,
      detail: `installed at more than one scope (${installs.map(i => i.label).join(', ')}); each command is checked twice. Remove one with \`${PRODUCT.cliName} uninstall --scope user|project\`.`,
    });
  if (!installs.length)
    checks.push({
      name: 'hooks',
      ok: false,
      detail: `no ${PRODUCT.displayName} hooks found; run \`${PRODUCT.cliName} init\``,
    });
  if (opts.selfTest) {
    for (const inst of installs.slice(0, 2)) {
      const adapter = inst.label.startsWith('Claude') ? 'claude' : 'cursor';
      const node = inst.node === 'node' ? 'node' : inst.node;
      const probe = DOCTOR_PROBE;
      const shell = (command: string) =>
        adapter === 'claude'
          ? {
              hook_event_name: 'PreToolUse',
              tool_name: 'Bash',
              tool_input: { command },
              cwd: env.cwd,
              session_id: 'doctor',
              permission_mode: 'default',
            }
          : { hook_event_name: 'beforeShellExecution', command, cwd: env.cwd, conversation_id: 'doctor' };
      const run = (input: object) => {
        const t0 = Date.now();
        const r = spawnSync(node, [inst.hookPath, adapter, ...(adapter === 'cursor' ? ['beforeShellExecution'] : [])], {
          input: JSON.stringify(input),
          encoding: 'utf8',
          windowsHide: true,
          timeout: 30000,
          env: { ...env.vars, SECURITY_PREFLIGHT_GATE_SHIP: 'off' },
          cwd: existingDir(env.cwd),
        });
        return { out: (r.stdout ?? '').trim(), code: r.status, ms: Date.now() - t0 };
      };
      const plain = run(shell('git status'));
      checks.push({
        name: `${inst.label} self-test: ordinary command`,
        ok: plain.out === '' && plain.code === 0,
        detail: plain.out === '' ? `no output (${plain.ms} ms)` : `unexpected output: ${plain.out.slice(0, 160)}`,
        ms: plain.ms,
      });
      // the built-in test name: denied without any network call, labelled as a test
      const made = run(shell(`npm install ${probe}`));
      let verdict = '';
      try {
        const j = JSON.parse(made.out);
        verdict = j.hookSpecificOutput?.permissionDecision ?? j.permission ?? '';
      } catch {
        verdict = made.out ? 'unparsable' : 'no output';
      }
      checks.push({
        name: `${inst.label} self-test: hallucinated-package block (${probe})`,
        ok: verdict === 'deny',
        detail: verdict === 'deny' ? `denied (${made.ms} ms)` : `expected deny, got ${verdict} (${made.ms} ms)`,
        ms: made.ms,
      });
    }
  }
  return checks;
}

// ---------- commands ----------

function parseAgents(v: string | undefined): Agent[] | 'auto' {
  if (!v || v === 'auto') return 'auto';
  return v
    .split(',')
    .map(s => s.trim())
    .filter((s): s is Agent => s === 'claude' || s === 'cursor');
}

function printPlan(plan: Plan, json: boolean): void {
  if (json) {
    process.stdout.write(
      JSON.stringify(
        {
          runtime: plan.runtime,
          node: plan.node,
          changes: plan.changes.map(c => ({
            file: c.file,
            action: c.action,
            what: c.what,
            note: c.note,
            entries: c.after,
          })),
          notes: plan.notes,
        },
        null,
        2,
      ) + '\n',
    );
    return;
  }
  const lines = [
    `${PRODUCT.displayName} init plan`,
    `- runtime: copy ${plural(plan.runtime.files.length, 'file')} to ${plan.runtime.to}${plan.runtime.exists ? ' (already there)' : ''}`,
    `- node: ${plan.node.path} (${plan.node.reason})`,
  ];
  for (const c of plan.changes) {
    lines.push(`- ${c.action.padEnd(9)} ${c.file}: ${c.what}`);
    if (c.note) lines.push(`    ${c.note}`);
    if ((c.action === 'create' || c.action === 'update') && c.after)
      lines.push(
        ...c.after
          .trimEnd()
          .split('\n')
          .map(l => '    ' + l),
      );
  }
  for (const n of plan.notes) lines.push(`note: ${n}`);
  process.stdout.write(lines.join('\n') + '\n');
}

export async function runInit(a: Args, env: SetupEnv = realSetupEnv()): Promise<void> {
  const scope = (str(a, 'scope') ?? 'user') as Scope;
  if (scope !== 'user' && scope !== 'project') {
    process.stderr.write('--scope must be user or project\n');
    process.exitCode = 2;
    return;
  }
  const agents = parseAgents(str(a, 'agent') ?? str(a, 'agents'));
  const plan = planInit({ agents, scope, gitHooks: !!a.flags['git-hooks'], agentsMd: !!a.flags['agents-md'] }, env);
  printPlan(plan, !!a.flags.json);
  // never apply without consent. --yes, or "y" to the question in a terminal; otherwise nothing changes.
  const apply = await consent(a, 'Apply these changes? [y/N] ');
  if (!apply) {
    if (!a.flags.json) process.stdout.write(notApplied(a));
    return;
  }
  try {
    const r = applyPlan(plan, env);
    process.stdout.write(
      `Applied: ${plural(r.written.length, 'file')} written${r.backups.length ? `, backups in ${path.dirname(r.backups[0])}` : ''}\n`,
    );
  } catch (e: any) {
    process.stderr.write(`init failed: ${e?.message ?? e}\n`);
    process.exitCode = 2;
    return;
  }
  if (!a.flags['no-first-scan']) await firstCheck(env);
}

/**
 * The first check: in a project, the ship gate's scan of the whole root with dependency lookups, under the
 * ship gate's budget, recording what is there as known, so the notice appears here where the person is looking and
 * the first deploy is warm. Outside a project it says nothing about findings.
 */
async function firstCheck(env: SetupEnv): Promise<void> {
  if (!hasProjectMarker(env.cwd)) return;
  const root = projectRoot(env.cwd);
  if (!isProjectRoot(root, env)) return;
  try {
    const { initialCheck } = await import('../gate/run');
    const r = await initialCheck(root, { env });
    if (!r) return;
    const lines: string[] = [];
    if (r.already) lines.push(`The baseline for ${root} was recorded at ${r.already}.`);
    else if (r.decision.incomplete)
      lines.push(
        `The first check of ${root} did not finish (${r.decision.incomplete}); the first deploy or push records the baseline instead.`,
      );
    else if (r.decision.agent_message) lines.push(r.decision.agent_message);
    lines.push(
      `The gate blocks only new findings; the findings the project has now are its baseline and do not block. Full list: ${PRODUCT.cliName} scan`,
    );
    process.stdout.write(lines.join('\n') + '\n');
  } catch {
    /* the first check is a courtesy */
  }
}

function existingDir(d: string): string | undefined {
  try {
    return fs.statSync(d).isDirectory() ? d : undefined;
  } catch {
    return undefined;
  }
}

export async function runDoctor(a: Args, env: SetupEnv = realSetupEnv()): Promise<void> {
  const checks = doctor(env, { selfTest: !a.flags['no-self-test'] });
  if (a.flags.json) process.stdout.write(JSON.stringify({ ok: checks.every(c => c.ok), checks }, null, 2) + '\n');
  else process.stdout.write(checks.map(c => `${c.ok ? 'ok  ' : 'FAIL'} ${c.name}: ${c.detail}`).join('\n') + '\n');
  process.exitCode = checks.every(c => c.ok) ? 0 : 1;
}

export async function runUninstall(a: Args, env: SetupEnv = realSetupEnv()): Promise<void> {
  const sv = str(a, 'scope') ?? 'all';
  if (!['user', 'project', 'all'].includes(sv)) {
    process.stderr.write('--scope must be user, project or all\n');
    process.exitCode = 2;
    return;
  }
  const changes = planUninstall(env, sv as Scope | 'all');
  for (const c of changes) process.stdout.write(`- ${c.action.padEnd(7)} ${c.file}\n`);
  if (!changes.length) process.stdout.write('Nothing to remove.\n');
  const apply = await consent(
    a,
    `${changes.length ? 'Remove these entries' : 'Continue'}${a.flags.purge ? ' and purge state, runtime and backups' : ''}? [y/N] `,
  );
  if (!apply) {
    process.stdout.write(notApplied(a));
    return;
  }
  applyUninstall(changes, env, !!a.flags.purge);
  process.stdout.write(`Removed${a.flags.purge ? '; state, runtime and backups purged' : ''}.\n`);
}

/** Consent to change files: --yes, or "y" typed in a terminal. --dry-run, or no terminal without --yes, changes nothing. */
async function consent(a: Args, question: string): Promise<boolean> {
  if (a.flags['dry-run']) return false;
  if (a.flags.yes) return true;
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
  const readline = await import('node:readline');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise<string>(res => rl.question(question, res));
  rl.close();
  return /^y(es)?$/i.test(answer.trim());
}

function notApplied(a: Args): string {
  if (a.flags['dry-run']) return 'Dry run: nothing changed.\n';
  if (!process.stdin.isTTY || !process.stdout.isTTY)
    return 'Nothing changed. No terminal to ask in: run again with --yes to apply.\n';
  return 'Nothing changed.\n';
}
