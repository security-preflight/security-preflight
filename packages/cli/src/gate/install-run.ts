// Install gate, the part with I/O: registry data cache first, under the gate's deadline, through a transport the
// caller closes when the deadline fires. Loaded only when a command installs or runs a package.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MemorySource } from '../../../core/src/project/source';
import { collectInventory } from '../../../core/src/deps/manifests';
import { lookupDependencies } from '../../../core/src/deps/check';
import { Budget, npmVersion, osvIds, type Net } from '../../../core/src/deps/clients';
import type { DepCache, DepData, DepDecl, FetchLike } from '../../../core/src/deps/types';
import { factKey, TTL } from '../../../core/src/deps/types';
import { judgeDecl, NEW_VERSION_HOURS, testNameKind } from '../../../core/src/deps/judge';
import { judgeInstall, type InstallAction, type NamedPackage } from '../../../core/src/gate/install';
import type { GateDecision, Spec } from '../../../core/src/gate/types';

const SIBLINGS = [
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  '.npmrc',
  '.yarnrc.yml',
  'pyproject.toml',
  'uv.lock',
  'poetry.lock',
  'Pipfile',
  'Pipfile.lock',
  'requirements.txt',
  'requirements-dev.txt',
  'pdm.lock',
];
const MAX_READ = 32 * 1024 * 1024;

function read(p: string): string | null {
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > MAX_READ) return null;
    return fs.readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}

export interface InstallRunOptions {
  fetch: FetchLike | null;
  cache: DepCache | null;
  /** Epoch ms when the gate must have answered. */
  deadline: number;
  now: Date;
  suppressedRules: Set<string>;
  what: string;
}

/** Registry configuration that applies in cwd (.npmrc, .yarnrc.yml), nearest first up to the project root. */
function registryFiles(cwd: string, root: string): Record<string, string> {
  const out: Record<string, string> = {};
  let d = path.resolve(cwd);
  for (let i = 0; i < 12; i++) {
    for (const f of ['.npmrc', '.yarnrc.yml'])
      if (!out[f]) {
        const t = read(path.join(d, f));
        if (t !== null) out[f] = t;
      }
    if (path.resolve(d) === path.resolve(root)) break;
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return out;
}

/** Named packages become a synthetic manifest so the inventory code applies the same private-registry rules as `scan`. */
function namedDecls(a: InstallAction, root: string): Array<{ decl: DepDecl; spec: Spec }> {
  const reg = a.packages.filter(s => s.source === 'registry' && s.name);
  if (!reg.length) return [];
  const files: Record<string, string> = {};
  if (a.ecosystem === 'npm') {
    Object.assign(files, registryFiles(a.cwd, root));
    if (a.registry) files['.npmrc'] = (files['.npmrc'] ?? '') + `\nregistry=${a.registry}\n`;
    files['package.json'] = JSON.stringify({
      name: 'gate-check',
      version: '0.0.0',
      dependencies: Object.fromEntries(reg.map(s => [s.name!, s.version ?? s.range ?? '*'])),
    });
  } else {
    const lines: string[] = [];
    if (a.registry) lines.push(`--index-url ${a.registry}`);
    for (const x of ('extraIndex' in a ? a.extraIndex : undefined) ?? []) lines.push(`--extra-index-url ${x}`);
    for (const s of reg)
      lines.push(
        s.version ? `${s.name}==${s.version}` : s.name! + (s.range && /^[<>=!~]/.test(s.range) ? s.range : ''),
      );
    files['requirements.txt'] = lines.join('\n') + '\n';
  }
  const inv = collectInventory(new MemorySource(files, a.cwd));
  const out: Array<{ decl: DepDecl; spec: Spec }> = [];
  for (const d of inv.decls) {
    if (!d.direct || d.kind !== 'registry') continue;
    const spec = reg.find(s => s.name === d.name || s.name?.toLowerCase() === d.name.toLowerCase());
    if (spec) out.push({ decl: { ...d, version: spec.version ?? null }, spec });
  }
  return out;
}

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'];

/**
 * The version of an npm package the project already has, from the nearest node_modules (what npx, dlx and
 * bunx run when it is there) or the nearest lockfile, searched from cwd up to the project root. Null when it has none.
 */
export function installedVersion(name: string, cwd: string, root: string): string | null {
  let d = path.resolve(cwd);
  for (let i = 0; i < 12; i++) {
    const pj = read(path.join(d, 'node_modules', ...name.split('/'), 'package.json'));
    if (pj) {
      try {
        const v = JSON.parse(pj).version;
        if (typeof v === 'string') return v;
      } catch {
        /* broken */
      }
    }
    const files: Record<string, string> = {};
    for (const l of LOCKFILES) {
      const t = read(path.join(d, l));
      if (t !== null) files[l] = t;
    }
    if (Object.keys(files).length) {
      // the inventory resolves lockfile versions for the packages a manifest names: name this one
      files['package.json'] = JSON.stringify({
        name: 'installed-check',
        version: '0.0.0',
        dependencies: { [name]: '*' },
      });
      const hit = collectInventory(new MemorySource(files, d)).decls.find(
        x => x.ecosystem === 'npm' && x.name === name && x.version,
      ); // the synthetic manifest says '*': a version can only come from the lockfile
      if (hit?.version) return hit.version;
    }
    if (path.resolve(d) === path.resolve(root)) break;
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return null;
}

/** The newest version published before the "new version" threshold (deps.dev package versions), for DEP004 advice. */
async function olderVersion(net: Net, eco: 'npm' | 'pypi', name: string, now: Date): Promise<string | null> {
  const key = `dd:vers:${eco}:${name}`;
  let list = net.cache?.get(key) as Array<[string, string]> | undefined;
  if (!list) {
    if (net.budget.left() < 200) return null;
    try {
      const r = await net.fetch(
        `https://api.deps.dev/v3/systems/${eco === 'npm' ? 'npm' : 'pypi'}/packages/${encodeURIComponent(name)}`,
        { signal: net.budget.signal() },
      );
      if (r.status !== 200) return null;
      const j = JSON.parse(await r.text());
      list = (j.versions ?? [])
        .filter((v: any) => typeof v.publishedAt === 'string')
        .map((v: any) => [String(v.versionKey?.version ?? ''), v.publishedAt] as [string, string])
        .slice(-400);
      net.cache?.set(key, list, TTL.found);
    } catch {
      return null;
    }
  }
  const limit = now.getTime() - NEW_VERSION_HOURS * 3600_000;
  const older = list!
    .filter(([v, at]) => v && !/-/.test(v) && Date.parse(at) < limit)
    .sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]));
  return older[0]?.[0] ?? null;
}

export async function runInstallGate(
  actions: InstallAction[],
  root: string,
  opts: InstallRunOptions,
): Promise<GateDecision & { offline?: boolean }> {
  const named: NamedPackage[] = [];
  const offRegistry: Array<{ raw: string; source: string }> = [];
  const manifestDirs: Array<{ cwd: string; files?: string[] }> = [];
  for (const a of actions) {
    for (const s of a.packages) if (s.source !== 'registry') offRegistry.push({ raw: s.raw, source: s.source });
    for (const { decl, spec } of namedDecls(a, root)) {
      // npx / dlx / bunx of a package the project has runs the installed copy (unless another version is asked for)
      const have =
        a.kind === 'run_remote' && a.ecosystem === 'npm' && !spec.version && (!spec.range || spec.range === 'latest')
          ? installedVersion(decl.name, a.cwd, root)
          : null;
      if (have) named.push({ decl: { ...decl, version: have }, explicitVersion: false, action: a, installed: true });
      else named.push({ decl, explicitVersion: !!spec.version, action: a });
    }
    if (a.kind === 'install' && a.manifest) manifestDirs.push({ cwd: a.cwd, files: a.files });
  }
  const left = () => opts.deadline - Date.now() - 150;
  if (!opts.fetch) {
    // no network: only the built-in test names can be judged; report the gap once for the rest
    const tests = named.filter(n => testNameKind(n.decl.name));
    const d = judgeInstall({
      named: tests,
      offRegistry,
      data: null,
      lockMalware: [],
      olderVersion: {},
      suppressed: opts.suppressedRules,
      what: opts.what,
      now: opts.now,
    });
    if (d.decision === 'deny') return d;
    return { ...d, offline: named.length > tests.length || manifestDirs.length > 0 };
  }
  // manifest installs: one malware sweep of the lockfile through OSV, existence of direct packages missing from it
  const lockMalware: Array<{ name: string; version: string; ids: string[]; file: string }> = [];
  const unlocked: DepDecl[] = [];
  let incomplete = false;
  for (const m of manifestDirs.slice(0, 3)) {
    const files: Record<string, string> = {};
    for (const f of SIBLINGS) {
      const t = read(path.join(m.cwd, f));
      if (t !== null) files[f] = t;
    }
    for (const f of m.files ?? []) {
      const t = read(path.resolve(m.cwd, f));
      if (t !== null) files[path.basename(f)] = t;
    }
    const inv = collectInventory(new MemorySource(files, m.cwd));
    const lockFiles = new Set(inv.manifests.filter(f => /lock|shrinkwrap|Pipfile\.lock/i.test(f)));
    const locked = new Set(
      inv.decls
        .filter(d => lockFiles.has(d.file) || (d.version && lockFiles.size))
        .map(d => `${d.ecosystem}:${d.name}`),
    );
    const pinned = inv.decls.filter(
      d => d.kind === 'registry' && d.version && !d.privateRegistry && !testNameKind(d.name),
    );
    const budget = new Budget(Math.max(100, left()), 2500, 4);
    const net: Net = { fetch: opts.fetch, cache: opts.cache, budget };
    const items = [
      ...new Map(
        pinned.map(d => [
          `${d.ecosystem}:${d.name}@${d.version}`,
          { eco: d.ecosystem, name: d.name, version: d.version },
        ]),
      ).values(),
    ].slice(0, 5000);
    const ids = await osvIds(net, items);
    if (budget.incomplete.size) incomplete = true;
    for (const it of items) {
      const list = ids.get(`${it.eco}:${it.name}@${it.version ?? ''}`) ?? [];
      const mal = list.filter(id => /^MAL-/.test(id));
      if (mal.length)
        lockMalware.push({
          name: it.name,
          version: it.version!,
          ids: mal,
          file: pinned.find(d => d.name === it.name)?.file ?? 'lockfile',
        });
    }
    for (const d of inv.decls)
      if (d.direct && d.kind === 'registry' && !d.privateRegistry && !locked.has(`${d.ecosystem}:${d.name}`))
        unlocked.push(d);
  }
  const allDecls = [...named.map(n => n.decl), ...unlocked.slice(0, 50)];
  let data: DepData | null = null;
  if (allDecls.length && left() > 100) {
    data = await lookupDependencies(
      { manifests: [], decls: allDecls, issues: [] },
      { fetch: opts.fetch, cache: opts.cache, budgetMs: left(), concurrency: 8, now: opts.now },
    );
    if (data.report.status === 'incomplete') incomplete = true;
  } else if (allDecls.length) incomplete = true;
  // advice for a very new version: the newest version older than the threshold
  const older: Record<string, string | null> = {};
  const adds: Record<string, boolean> = {};
  if (data) {
    const net: Net = { fetch: opts.fetch, cache: opts.cache, budget: new Budget(Math.max(100, left()), 2000, 4) };
    await Promise.all(
      named
        .filter(n => !n.installed && judgeDecl(n.decl, data!, opts.now).some(h => h.rule === 'DEP004'))
        .slice(0, 4)
        .map(async n => {
          const fk = factKey(n.decl.ecosystem, n.decl.name);
          older[fk] = await olderVersion(net, n.decl.ecosystem, n.decl.name, opts.now);
          // does the new version add an install script the previous one did not have? (npm version manifests carry
          // hasInstallScript; PyPI has no such flag, so this is npm only)
          const f = data!.facts[fk];
          const ver = n.decl.version ?? f?.latest ?? null;
          if (n.decl.ecosystem === 'npm' && older[fk] && ver && f?.versions?.[ver]?.installScript) {
            const prev = await npmVersion(net, n.decl.name, older[fk]);
            if (prev.versions?.[older[fk]!]?.installScript === false) adds[fk] = true;
          }
        }),
    );
  }
  const allNamed = [...named, ...unlocked.map(d => ({ decl: d, explicitVersion: false, action: actions[0] }))];
  const decision = judgeInstall({
    named: allNamed,
    offRegistry,
    data,
    lockMalware,
    olderVersion: older,
    addsInstallScript: adds,
    suppressed: opts.suppressedRules,
    what: opts.what,
    now: opts.now,
  });
  if (incomplete && decision.decision === 'pass') {
    decision.incomplete = 'timeout';
    decision.ran = false;
  }
  return decision;
}
