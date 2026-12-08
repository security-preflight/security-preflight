// The gate: harness-neutral events in, one decision out. Loads the dependency code and the engine only when a
// gate needs them. Every gate runs under a hard wall-clock deadline counted from process start; when it fires the
// network is closed, the worker and git processes are stopped, and the fail-open answer is returned.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PRODUCT } from '../../../core/src/product';
import { plural } from '../../../core/src/util/plural';
import { classify } from '../../../core/src/gate/classify';
import { clean, failOpen, makeDecision, merge, pass, q } from '../../../core/src/gate/messages';
import { judgeSession } from '../../../core/src/gate/session';
import { writeGuard } from '../../../core/src/gate/write';
import { guardedKind, judgeSettingsWrite, knownInstaller, weakenAsk } from '../../../core/src/gate/weaken';
import { guardedHit } from './guard';
import { noteOnce, noteOncePerSession, type ProjectState } from '../../../core/src/gate/state';
import type { Action, GateDecision, GateEvent, GateName } from '../../../core/src/gate/types';
import {
  canonicalPath,
  configDir,
  dataDir,
  isProjectRoot,
  nativePath,
  ownDirSpellings,
  projectRoot,
  realEnv,
  type Env,
} from './paths';
import { loadOrNewState, loadSettings, loadState, saveState, type GateSettings } from './settings';
import { defaultBranch, isIgnored, killGit, pushTargets } from './git';
import type { ShipRunInput, ShipRunOutput } from './ship-run';

export const HARD_STOP_MS: Record<Exclude<GateName, 'none' | 'weaken'>, number> = {
  install: 3000,
  write: 2000,
  commit: 5000,
  ship: 20000,
  push: 20000,
  session: 1000,
};

export interface RunOptions {
  env?: Env;
  /** Write state (known findings, notes). False for the preview command without --record. */
  record?: boolean;
  /** Epoch ms the process started (deadlines count from here). */
  started?: number;
  now?: () => Date;
}

const processStart = Date.now() - Math.round(process.uptime() * 1000);

function deadlineFor(gate: keyof typeof HARD_STOP_MS, opts: RunOptions): number {
  const env = (opts.env ?? realEnv()).vars;
  const o = Number(env[`SECURITY_PREFLIGHT_DEADLINE_MS_${gate.toUpperCase()}`] ?? env.SECURITY_PREFLIGHT_DEADLINE_MS);
  const ms = Number.isFinite(o) && o > 0 ? o : HARD_STOP_MS[gate];
  return (opts.started ?? processStart) + ms;
}

type Raced<T> = { ok: true; v: T } | { ok: false; timeout: boolean; error?: string };

/** Race work against a deadline; onTimeout releases resources (sockets, worker, git). */
async function race<T>(work: Promise<T>, deadlineAt: number, onTimeout: () => void): Promise<Raced<T>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<Raced<T>>(res => {
    timer = setTimeout(
      () => {
        try {
          onTimeout();
        } catch {
          /* ignore */
        }
        res({ ok: false, timeout: true });
      },
      Math.max(0, deadlineAt - Date.now()),
    );
  });
  const done = work.then(
    v => ({ ok: true, v }) as Raced<T>,
    e => ({ ok: false, timeout: false, error: String(e?.message ?? e).slice(0, 200) }) as Raced<T>,
  );
  const r = await Promise.race([done, timeout]);
  if (timer) clearTimeout(timer);
  return r;
}

function smallRead(p: string): string | null {
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > 256 * 1024) return null;
    return fs.readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}

interface Ctx {
  opts: RunOptions;
  env: Env;
  now: Date;
  session?: string;
  record: boolean;
}

/** Fail open, saying so at most once per session per reason (needs the project's state). */
function failOpenOnce(
  ctx: Ctx,
  gate: GateName,
  reason: 'timeout' | 'offline' | 'error',
  root: string | null,
  what: string,
): GateDecision {
  let speak = true;
  if (root && isProjectRoot(root, ctx.env)) {
    const st = loadOrNewState(root, ctx.now, ctx.env);
    speak = noteOncePerSession(st, ctx.session, `${gate}:${reason}`);
    if (ctx.record) saveState(st, ctx.env);
  }
  return failOpen(gate, reason, speak, what);
}

export async function runEvent(ev: GateEvent, opts: RunOptions = {}): Promise<GateDecision> {
  const t0 = Date.now();
  // Harnesses pass the folder as they spell it (a link, a Windows short name); git reports the real path. The file of
  // a write keeps the agent's spelling for messages; beforeWrite resolves it.
  ev = { ...ev, cwd: canonicalPath(nativePath(ev.cwd)) } as GateEvent;
  if (ev.event === 'before_write') ev = { ...ev, file: nativePath(ev.file) };
  const ctx: Ctx = {
    opts,
    env: opts.env ?? realEnv(),
    now: (opts.now ?? (() => new Date()))(),
    session: 'session' in ev ? ev.session : undefined,
    record: opts.record ?? true,
  };
  let d: GateDecision;
  try {
    switch (ev.event) {
      case 'before_shell':
        d = await beforeShell(ctx, ev);
        break;
      case 'before_write':
        d = await beforeWrite(ctx, ev);
        break;
      case 'session_start':
        d = await sessionStart(ctx, ev);
        break;
      case 'git_pre_commit':
        d = await commit(ctx, ev.cwd, false, [], true);
        break;
      case 'git_pre_push':
        d = await prePush(ctx, ev);
        break;
      default:
        d = pass();
    }
  } catch (e: any) {
    d = failOpen('none', 'error', true, 'this action');
  }
  d.ms = Date.now() - t0;
  return d;
}

// ---------- before_shell ----------

async function beforeShell(ctx: Ctx, ev: Extract<GateEvent, { event: 'before_shell' }>): Promise<GateDecision> {
  const actions = classify(ev.command, {
    cwd: path.resolve(ev.cwd || '.'),
    dialect: ev.dialect,
    readFile: smallRead,
    guarded: ownDirSpellings(ctx.env),
  });
  if (!actions.length) return pass();
  // the classifier follows `cd` as written, so a folder reached through a link keeps the link's spelling until here
  for (const a of actions) if ('cwd' in a) a.cwd = canonicalPath(a.cwd);
  const rootOf = (dir: string) => {
    const r = projectRoot(dir);
    return isProjectRoot(r, ctx.env) ? r : null;
  };
  const root = rootOf(ev.cwd || '.');
  const settings = loadSettings(root, ctx.env);
  const out: GateDecision[] = [];
  const what = clean(ev.command, 100);
  const all = actions.filter(
    (a): a is Extract<Action, { kind: 'install' | 'run_remote' }> => a.kind === 'install' || a.kind === 'run_remote',
  );
  const installs = mergeInstalls(all.filter(a => a.packages.length || (a.kind === 'install' && a.manifest)));
  if (installs.length && settings.on.install)
    out.push(await installGate(ctx, installs, root ?? path.resolve(ev.cwd || '.'), settings, what));
  // names from a variable, a substitution or another program's output: never silent, never blocking
  const unreadable = all.filter(a => a.unreadable);
  if (unreadable.length && settings.on.install) {
    const eco = unreadable[0].ecosystem === 'pypi' ? 'pypi' : 'npm';
    out.push(
      makeDecision(
        'install',
        'note',
        `Security Preflight: the package names in ${q(what, 100)} come from a variable, a substitution or another program's output, so they could not be read or checked. Check them first: ${PRODUCT.cliName} packages ${eco}:<name> …`,
        '',
      ),
    );
  }
  for (const a of actions) {
    if (a.kind === 'fetch_exec' && settings.on.install) {
      const host = a.host ? clean(a.host, 80) : 'the network';
      const tool = knownInstaller(a.url);
      // the vendor's own install script at its documented HTTPS address is a note, everything else asks
      if (tool)
        out.push(
          makeDecision(
            'install',
            'note',
            `Security Preflight: ${q(a.url, 120)} is the official installer of ${tool}; it was not reviewed. It runs with your user's rights.`,
            '',
          ),
        );
      else
        out.push(
          makeDecision(
            'install',
            'ask',
            [
              `Security Preflight: this command downloads a script from ${host} and runs it at once, unreviewed. That requires the developer's approval.`,
              `Safer: download it to a file, read it, then run it.`,
            ],
            `Security Preflight: run a script downloaded from ${host} without reading it first?`,
          ),
        );
    }
    if (a.kind === 'weaken') out.push(weaken(ctx, a, ev.command));
  }
  const commitA = actions.find((a): a is Extract<Action, { kind: 'commit' }> => a.kind === 'commit');
  if (commitA && settings.on.commit) out.push(await commit(ctx, commitA.cwd, commitA.all, commitA.adds, false));
  for (const a of actions) if (a.kind === 'push' && settings.on.push) out.push(await push(ctx, a, settings));
  const seen = new Set<string>();
  for (const a of actions) {
    if (a.kind !== 'ship' || !settings.on.ship) continue;
    const target = a.config ? canonicalPath(path.dirname(a.config)) : a.cwd;
    const r = rootOf(target);
    if (!r || seen.has(r + '\u0001' + target)) continue;
    seen.add(r + '\u0001' + target);
    out.push(await ship(ctx, r, target, 'ship', clean(a.command, 100), settings));
  }
  // project config keys the gate ignored (config trust): one note per key per project
  if (root && settings.ignored.length && out.some(d => d.decision !== 'pass' || d.gate !== 'none')) {
    const st = loadOrNewState(root, ctx.now, ctx.env);
    const fresh = settings.ignored.filter(k => noteOnce(st, `config-trust:${k}`, ctx.now));
    if (fresh.length) {
      if (ctx.record) saveState(st, ctx.env);
      out.push(
        makeDecision(
          'none',
          'note',
          `Security Preflight: ${PRODUCT.configFile} in this project tries to change ${fresh.map(k => q(k, 30)).join(', ')}; a project config cannot switch a gate off, loosen it or raise its budgets, so that was ignored. Gate settings live in the user's config.`,
          '',
        ),
      );
    }
  }
  return out.length ? merge(out) : pass();
}

/** One action per (kind, manager, place, registry): a long command line cannot multiply the gate's work. */
function mergeInstalls(
  list: Extract<Action, { kind: 'install' | 'run_remote' }>[],
): Extract<Action, { kind: 'install' | 'run_remote' }>[] {
  const out = new Map<string, Extract<Action, { kind: 'install' | 'run_remote' }>>();
  for (const a of list) {
    const key = JSON.stringify([
      a.kind,
      a.manager,
      a.ecosystem,
      a.cwd,
      a.registry ?? '',
      a.kind === 'install' ? [a.manifest, a.extraIndex ?? [], a.files ?? [], !!a.ignoreScripts] : [],
    ]);
    const cur = out.get(key);
    if (!cur) {
      out.set(key, { ...a, packages: [...a.packages] });
      continue;
    }
    const seen = new Set(cur.packages.map(p => p.raw));
    for (const p of a.packages)
      if (!seen.has(p.raw)) {
        cur.packages.push(p);
        seen.add(p.raw);
      }
  }
  return [...out.values()];
}

async function installGate(
  ctx: Ctx,
  actions: Extract<Action, { kind: 'install' | 'run_remote' }>[],
  root: string,
  settings: GateSettings,
  what: string,
): Promise<GateDecision> {
  const deadline = deadlineFor('install', ctx.opts);
  const [{ runInstallGate }, { DiskDepCache }] = await Promise.all([import('./install-run'), import('../cache')]);
  const offline = ctx.env.vars.SECURITY_PREFLIGHT_OFFLINE === '1';
  // the transport (node:https) loads only when a lookup misses the cache
  let transport: import('../net').Transport | null = null;
  let closed = false;
  const lazyFetch: import('../../../core/src/deps/types').FetchLike = async (url, init) => {
    if (!transport) {
      const { createTransport } = await import('../net');
      if (closed) throw Object.assign(new Error('network closed'), { name: 'AbortError' });
      transport ??= createTransport();
    }
    return transport.fetch(url, init);
  };
  const closeNet = () => {
    closed = true;
    transport?.close();
  };
  const cache = new DiskDepCache();
  const r = await race(
    runInstallGate(actions, root, {
      fetch: offline ? null : lazyFetch,
      cache,
      deadline,
      now: ctx.now,
      suppressedRules: settings.suppressedRules,
      what,
    }),
    deadline,
    closeNet,
  );
  closeNet();
  if (r.ok) {
    try {
      cache.flush();
    } catch {
      /* best effort */
    }
  }
  if (!r.ok) return failOpenOnce(ctx, 'install', r.timeout ? 'timeout' : 'error', root, `the packages in ${what}`);
  if (r.v.offline) return failOpenOnce(ctx, 'install', 'offline', root, `the packages in ${what}`);
  if (r.v.incomplete) {
    const fo = failOpenOnce(ctx, 'install', r.v.incomplete, root, `every package in ${what}`);
    return r.v.decision === 'pass' ? fo : { ...r.v, ran: false };
  }
  return r.v;
}

/** Our data and config folders: deleting or rewriting them switches the gate off. */
export function guardedDirs(env: Env): string[] {
  return [dataDir(env), configDir(env)];
}

function weaken(ctx: Ctx, a: Extract<Action, { kind: 'weaken' }>, command: string): GateDecision {
  // removing the hooks, confirming on the person's behalf, making a switch-off permanent, deleting our files
  if (a.what === 'uninstall' || a.what === 'ack') return weakenAsk(a.what, '', command);
  if (a.what === 'env_persist')
    return weakenAsk(
      'env_persist',
      `${(a.vars ?? []).join(', ')} through ${a.reason ?? 'a permanent setting'}`,
      command,
    );
  if (a.what === 'settings_change') {
    const hit = (a.paths ?? []).map(p => guardedHit(p, a.cwd, ctx.env)).find((x): x is string => !!x);
    return hit ? weakenAsk('settings_change', hit, command) : pass('weaken');
  }
  const root = projectRoot(a.cwd);
  if (!isProjectRoot(root, ctx.env)) return pass('weaken');
  const st = loadState(root, ctx.env);
  if (!st) return pass('weaken');
  const nowIso = ctx.now.toISOString();
  const blocking = st.lastScan?.blocking ?? [];
  let d: GateDecision = pass('weaken');
  if (a.what === 'dismiss' && a.finding) {
    st.pendingDismiss = [
      ...(st.pendingDismiss ?? []).filter(p => Date.now() - Date.parse(p.at) < 3600_000 && p.id !== a.finding),
      { id: a.finding, at: nowIso },
    ].slice(-20);
    const f = blocking.find(b => b.id === a.finding);
    if (f) {
      st.weakenAskAt = nowIso;
      d = makeDecision(
        'weaken',
        'ask',
        [
          `Security Preflight: ${a.finding} blocks deploys (${f.rule}, ${clean(f.title, 90)}). Dismissing it requires the developer's approval; your reason is shown to them.`,
        ],
        [
          `Security Preflight: the agent wants to dismiss a finding that blocks deploys: ${f.rule} ${clean(f.title, 80)} (${clean(f.file, 60)}:${f.line}).`,
          `Reason given: ${a.reason ? q(a.reason, 160) : '(none)'}`,
          `Allow the dismissal?`,
        ],
        { findings: [f.id] },
      );
    }
  } else if (a.what === 'baseline_write' && blocking.length) {
    st.weakenAskAt = nowIso;
    d = makeDecision(
      'weaken',
      'ask',
      [
        `Security Preflight: writing the baseline would hide ${plural(blocking.length, 'finding')} that ${blocking.length === 1 ? 'blocks' : 'block'} deploys from every later scan. That requires the developer's approval.`,
      ],
      [
        `Security Preflight: the agent wants to write a baseline that hides ${plural(blocking.length, 'deploy-blocking finding')} (worst: ${blocking[0].rule} ${clean(blocking[0].title, 70)}). Allow?`,
      ],
      { findings: blocking.slice(0, 20).map(b => b.id) },
    );
  }
  if (ctx.record) saveState(st, ctx.env);
  return d;
}

// ---------- commit, push, ship ----------

async function commit(ctx: Ctx, cwd: string, all: boolean, adds: string[], stagedOnly: boolean): Promise<GateDecision> {
  const deadline = deadlineFor('commit', ctx.opts);
  const { commitGate } = await import('./commit');
  const r = await race(commitGate({ cwd, all, adds, stagedOnly }), deadline, killGit);
  if (!r.ok) return failOpenOnce(ctx, 'commit', r.timeout ? 'timeout' : 'error', projectRoot(cwd), 'this commit');
  return r.v;
}

async function push(ctx: Ctx, a: Extract<Action, { kind: 'push' }>, settings: GateSettings): Promise<GateDecision> {
  const f = new Set(a.flags);
  if (f.has('--dry-run') || f.has('-n') || f.has('--delete') || f.has('-d')) return pass('push');
  if (
    (f.has('--tags') || f.has('--follow-tags')) &&
    !a.refs.length &&
    !f.has('--all') &&
    !f.has('--mirror') &&
    f.has('--tags')
  )
    return pass('push');
  if (settings.push === 'never') return pass('push');
  const root = projectRoot(a.cwd);
  if (!isProjectRoot(root, ctx.env)) return pass('push');
  const { remote, branches } = await pushTargets(a.cwd, a.remote, a.refs);
  const defaults = settings.push === 'always' ? [] : await defaultBranch(a.cwd, remote);
  const everything = f.has('--all') || f.has('--mirror');
  const gated =
    settings.push === 'always' ||
    everything ||
    branches.some(b => defaults.includes(b) || settings.productionBranches.includes(b));
  if (!gated) return pass('push');
  return ship(
    ctx,
    root,
    root,
    'push',
    `git push ${clean(remote, 40)} ${branches.map(b => clean(b, 40)).join(' ') || '(all)'}`.trim(),
    settings,
  );
}

async function prePush(ctx: Ctx, ev: Extract<GateEvent, { event: 'git_pre_push' }>): Promise<GateDecision> {
  const settings = loadSettings(null, ctx.env);
  if (!settings.on.push || settings.push === 'never') return pass('push');
  const root = projectRoot(ev.cwd);
  if (!isProjectRoot(root, ctx.env)) return pass('push');
  const st = loadState(root, ctx.env);
  if (st?.pendingAck) {
    return makeDecision(
      'push',
      'deny',
      [
        `Security Preflight: findings were dismissed or suppressed without the developer's approval (${st.pendingAck.what
          .slice(0, 2)
          .map(w => clean(w, 100))
          .join('; ')}).`,
        `Run \`${PRODUCT.cliName} ack\` in a terminal to confirm, then push again.`,
      ],
      `Security Preflight: run ${PRODUCT.cliName} ack in a terminal before pushing.`,
    );
  }
  const branches = ev.updates
    .filter(u => !/^0+$/.test(u.localSha) && u.remoteRef.startsWith('refs/heads/'))
    .map(u => u.remoteRef.slice('refs/heads/'.length));
  if (!branches.length) return pass('push');
  const defaults = settings.push === 'always' ? [] : await defaultBranch(ev.cwd, ev.remote ?? 'origin');
  if (
    settings.push !== 'always' &&
    !branches.some(b => defaults.includes(b) || settings.productionBranches.includes(b))
  )
    return pass('push');
  const d = await ship(
    ctx,
    root,
    root,
    'push',
    `git push ${clean(ev.remote ?? '', 40)} ${branches.map(b => clean(b, 40)).join(' ')}`.trim(),
    settings,
  );
  if (d.decision === 'ask') {
    // nobody to ask in a git hook: a weakening blocks the push until `ack` is run in a terminal
    const s2 = loadOrNewState(root, ctx.now, ctx.env);
    s2.pendingAck = {
      at: ctx.now.toISOString(),
      what: d.agent_message
        .split('\n')
        .filter(l => l.startsWith('- '))
        .map(l => l.slice(2))
        .slice(0, 5),
    };
    if (ctx.record) saveState(s2, ctx.env);
    return makeDecision(
      'push',
      'deny',
      [...d.agent_message.split('\n'), `Run \`${PRODUCT.cliName} ack\` in a terminal to confirm, then push again.`],
      `Security Preflight: run ${PRODUCT.cliName} ack in a terminal before pushing.`,
    );
  }
  return d;
}

function workerUrl(): URL | null {
  try {
    const u = new URL('./ship-worker.mjs', import.meta.url);
    return fs.existsSync(fileURLToPath(u)) ? u : null;
  } catch {
    return null;
  }
}

async function ship(
  ctx: Ctx,
  root: string,
  target: string,
  mode: 'ship' | 'push',
  what: string,
  settings: GateSettings,
  fromInit = false,
): Promise<GateDecision> {
  const deadline = deadlineFor(mode, ctx.opts);
  const state: ProjectState = loadOrNewState(root, ctx.now, ctx.env);
  const input: ShipRunInput = {
    root,
    target,
    mode,
    what,
    failOn: settings.failOn,
    state,
    deadline,
    offline: ctx.env.vars.SECURITY_PREFLIGHT_OFFLINE === '1',
    now: ctx.now.getTime(),
    ...(fromInit ? { fromInit } : {}),
  };
  const url = workerUrl();
  let r: Raced<ShipRunOutput>;
  if (url) {
    const { Worker } = await import('node:worker_threads');
    const w = new Worker(url, { workerData: input, stdout: true, stderr: true });
    // the worker scans; this thread does the registry lookups it asks for, at the same time
    const net: { t: import('../net').Transport | null } = { t: null };
    const work = new Promise<ShipRunOutput>((res, rej) => {
      w.on('message', (m: any) => {
        if (m?.type === 'deps') {
          void (async () => {
            let data = null;
            try {
              const [{ createTransport }, { DiskDepCache }, { lookupDependencies }] = await Promise.all([
                import('../net'),
                import('../cache'),
                import('../../../core/src/deps/check'),
              ]);
              net.t = createTransport();
              const cache = new DiskDepCache();
              data = await lookupDependencies(m.inv, { fetch: net.t.fetch, cache, budgetMs: m.budgetMs, now: ctx.now });
              cache.flush();
            } catch {
              data = null;
            } finally {
              net.t?.close();
            }
            try {
              w.postMessage({ type: 'depsResult', data });
            } catch {
              /* worker gone */
            }
          })();
          return;
        }
        if (m?.ok) res(m.r);
        else rej(new Error(m?.error ?? 'worker failed'));
      });
      w.once('error', e => rej(e));
      w.once('exit', code => rej(new Error(`worker exited ${code}`)));
    });
    r = await race(work, deadline, () => {
      net.t?.close();
      void w.terminate();
    });
    net.t?.close();
    void w.terminate();
  } else {
    // unbundled (tests on sources): no worker file; the deadline cannot stop a synchronous scan here
    const { runShip } = await import('./ship-run');
    r = await race(runShip(input), deadline, () => {});
  }
  if (!r.ok) return failOpenOnce(ctx, mode, r.timeout ? 'timeout' : 'error', root, what);
  if (r.v.state && ctx.record) saveState(r.v.state, ctx.env);
  return r.v.decision;
}

/**
 * The first check, run by `init` in a project: the ship gate's scan of the whole root with dependency
 * lookups, under the ship gate's budget, recording the known findings. Null outside a project; `already` when the
 * known findings were recorded before.
 */
export async function initialCheck(
  root: string,
  opts: RunOptions = {},
): Promise<{ decision: GateDecision; already?: string } | null> {
  const env = opts.env ?? realEnv();
  if (!isProjectRoot(root, env)) return null;
  const st = loadState(root, env);
  if (st?.known) return { decision: pass('push'), already: st.lastScan?.at ?? st.created };
  const ctx: Ctx = {
    opts: { ...opts, started: Date.now() },
    env,
    now: (opts.now ?? (() => new Date()))(),
    record: true,
  };
  return { decision: await ship(ctx, root, root, 'push', 'the first check', loadSettings(root, env), true) };
}

// ---------- before_write, session_start ----------

async function beforeWrite(ctx: Ctx, ev: Extract<GateEvent, { event: 'before_write' }>): Promise<GateDecision> {
  // `named` is the path as the agent spelled it, which settings files are recognised by (a linked .claude folder keeps
  // its name only there); `file` is where it is, for the project, the state and git
  const named = path.resolve(ev.cwd || '.', ev.file || '.');
  const file = canonicalPath(named);
  const root = projectRoot(path.dirname(file));
  const settings = loadSettings(isProjectRoot(root, ctx.env) ? root : null, ctx.env);
  // messages name the file relative to its project; git is asked about the absolute path
  const shown = isProjectRoot(root, ctx.env) ? path.relative(root, file).replace(/\\/g, '/') : file;
  // a write that removes or changes our entries, or switches the gate off through a settings env block
  const weak = settingsWrite(ctx, ev, named, file, shown);
  if (weak) return weak;
  if (!settings.on.write) return pass('write');
  const deadline = deadlineFor('write', ctx.opts);
  const r = await race(
    writeGuard(shown, ev.texts ?? [], { isIgnored: () => isIgnored(file, existingDir(path.dirname(file))) }),
    deadline,
    killGit,
  );
  if (!r.ok)
    return failOpenOnce(ctx, 'write', r.timeout ? 'timeout' : 'error', root, `the write to ${clean(ev.file, 80)}`);
  if (r.v.decision === 'ask' && r.v.gate === 'weaken' && isProjectRoot(root, ctx.env) && ctx.record) {
    const st = loadOrNewState(root, ctx.now, ctx.env);
    st.weakenAskAt = ctx.now.toISOString();
    saveState(st, ctx.env);
  }
  return r.v;
}

function settingsWrite(
  ctx: Ctx,
  ev: Extract<GateEvent, { event: 'before_write' }>,
  named: string,
  file: string,
  shown: string,
): GateDecision | null {
  const key = (p: string) => {
    const r = path.resolve(p).replace(/[\\/]+$/, '');
    return ctx.env.platform === 'win32' ? r.toLowerCase() : r;
  };
  const f = key(file);
  for (const d of guardedDirs(ctx.env)) {
    const k = key(d);
    if (f === k || f.startsWith(k + path.sep))
      return weakenAsk(
        'settings_write',
        `it writes inside Security Preflight's own ${d === dataDir(ctx.env) ? 'data' : 'config'} folder (${q(path.relative(d, file) || file, 100)})`,
        `write ${file}`,
      );
  }
  const kind = guardedKind(named) ?? guardedKind(file);
  if (!kind) return null;
  let disk: string | null = null;
  try {
    const st = fs.statSync(file);
    if (st.isFile() && st.size <= 2 * 1024 * 1024) disk = fs.readFileSync(file, 'utf8');
  } catch {
    disk = null;
  }
  const why = judgeSettingsWrite({
    shown,
    kind,
    texts: ev.texts ?? [],
    oldTexts: ev.oldTexts,
    whole: ev.whole === true,
    disk,
  });
  return why ? weakenAsk('settings_write', why, `write ${shown}`) : null;
}

function existingDir(d: string): string {
  let cur = d;
  for (let i = 0; i < 40; i++) {
    try {
      if (fs.statSync(cur).isDirectory()) return cur;
    } catch {
      /* missing */
    }
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return d;
}

async function sessionStart(ctx: Ctx, ev: Extract<GateEvent, { event: 'session_start' }>): Promise<GateDecision> {
  const root = projectRoot(ev.cwd || '.');
  if (!isProjectRoot(root, ctx.env)) return pass('session');
  const settings = loadSettings(null, ctx.env);
  if (!settings.on.session) return pass('session');
  const st = loadOrNewState(root, ctx.now, ctx.env);
  const { decision, state } = judgeSession(st, ctx.now);
  if (state && state !== st && ctx.record) saveState(state, ctx.env);
  return decision;
}
