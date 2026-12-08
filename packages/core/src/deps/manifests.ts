// Dependency inventory: npm and PyPI manifests, lockfiles and registry configuration, read from a FileSource.
// No network here. Formats: package.json with package-lock.json / npm-shrinkwrap.json (v1-v3), pnpm-lock.yaml (v5-v9),
// yarn.lock (v1 and Berry), bun.lock (text; bun.lockb is binary and only counts as present);
// requirements*.txt, pyproject.toml (PEP 621, PEP 735 groups, Poetry, uv), uv.lock, poetry.lock, Pipfile, Pipfile.lock.
import { parse as parseToml } from 'smol-toml';
import type { FileSource } from '../project/source';
import { dirOf, joinPath } from '../project/detect';
import { stripJsonc } from '../project/wrangler';
import type { DeclKind, DepDecl, DepInventory, DepIssue, Ecosystem } from './types';

const NPM_LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
const PUBLIC_NPM =
  /^(https?:\/\/)?(registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmmirror\.com|registry\.npm\.taobao\.org)(\/|$)/i;
const PUBLIC_PYPI = /^(https?:\/\/)?(pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)(\/|$)/i;
/** Manifests in these folders are test data, backups or build copies, not the app's dependencies. */
const SKIP_DIR =
  /(^|\/)(node_modules|fixtures?|__fixtures__|__mocks__|tests?\/fixtures|dist|build|out|\.output|vendor|site-packages|\.venv|venv|backups?|[\w.-]*[-_.]backup|archive)(\/|$)/;

export function normalisePypi(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function host(url: string): string {
  return url
    .replace(/^[a-z+]+:\/\//i, '')
    .replace(/^[^@/]*@/, '')
    .split('/')[0]
    .toLowerCase();
}

function lineOfIndex(text: string, idx: number): number {
  if (idx < 0) return 1;
  let n = 1;
  for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

interface NpmRegistryConfig {
  defaultRegistry: string | null;
  scopes: Record<string, string>;
}

function readNpmRegistries(src: FileSource, dir: string, root: string): NpmRegistryConfig {
  const cfg: NpmRegistryConfig = { defaultRegistry: null, scopes: {} };
  let d = dir;
  // npm reads the project .npmrc (next to package.json); a workspace root's .npmrc applies to its packages too.
  for (let i = 0; i < 8; i++) {
    const npmrc = src.readText(joinPath(d, '.npmrc'));
    if (npmrc) {
      for (const raw of npmrc.split(/\r?\n/)) {
        const l = raw.trim();
        if (!l || l.startsWith('#') || l.startsWith(';')) continue;
        const m = /^(@[\w.-]+):registry\s*=\s*(\S+)/.exec(l);
        if (m && !cfg.scopes[m[1]]) {
          if (!PUBLIC_NPM.test(m[2])) cfg.scopes[m[1]] = host(m[2]);
          continue;
        }
        const r = /^registry\s*=\s*(\S+)/.exec(l);
        if (r && !cfg.defaultRegistry && !PUBLIC_NPM.test(r[1])) cfg.defaultRegistry = host(r[1]);
      }
    }
    const yarnrc = src.readText(joinPath(d, '.yarnrc.yml'));
    if (yarnrc) {
      const r = /^npmRegistryServer:\s*["']?([^"'\s]+)/m.exec(yarnrc);
      if (r && !cfg.defaultRegistry && !PUBLIC_NPM.test(r[1])) cfg.defaultRegistry = host(r[1]);
      const scopes = /^npmScopes:\s*\n((?:[ \t]+.*\n?)*)/m.exec(yarnrc);
      if (scopes) {
        let cur: string | null = null;
        for (const l of scopes[1].split(/\r?\n/)) {
          const s = /^\s{2}["']?([\w.-]+)["']?:\s*$/.exec(l);
          if (s) {
            cur = '@' + s[1];
            continue;
          }
          const u = /^\s{4}npmRegistryServer:\s*["']?([^"'\s]+)/.exec(l);
          if (u && cur && !cfg.scopes[cur] && !PUBLIC_NPM.test(u[1])) cfg.scopes[cur] = host(u[1]);
        }
      }
    }
    if (d === root || d === '.') break;
    d = dirOf(d);
  }
  return cfg;
}

function classifyNpmSpec(spec: string): { kind: DeclKind; target?: string; range: string } {
  const s = spec.trim();
  if (/^workspace:/.test(s)) return { kind: 'workspace', range: s };
  if (/^(file|link|portal):/.test(s) || /^\.{0,2}\//.test(s))
    return { kind: /^link:|^portal:/.test(s) ? 'link' : 'file', range: s };
  if (/^npm:/.test(s)) {
    const body = s.slice(4);
    const at = body.lastIndexOf('@');
    return at > 0
      ? { kind: 'alias', target: body.slice(0, at), range: body.slice(at + 1) }
      : { kind: 'alias', target: body, range: '' };
  }
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/.test(s) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(s))
    return { kind: 'git', range: s };
  if (/^https?:\/\//.test(s)) return { kind: 'url', range: s };
  return { kind: 'registry', range: s };
}

function exactVersion(range: string): string | null {
  const m = /^=?v?(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)$/.exec(range.trim());
  return m ? m[1] : null;
}

/** name and version from "name@1.2.3" or "@scope/name@1.2.3". */
function splitAt(s: string): [string, string] | null {
  const at = s.lastIndexOf('@');
  if (at <= 0) return null;
  return [s.slice(0, at), s.slice(at + 1)];
}

interface LockView {
  file: string;
  /** version of a direct dependency of the importer at relDir (relative to the lockfile's directory). */
  direct(relDir: string, name: string, spec: string): { version: string | null; resolvedHost: string | null } | null;
  /** every package in the lockfile */
  all: Array<{ name: string; version: string; resolvedHost: string | null; dev: boolean }>;
  readable: boolean;
}

function npmLock(file: string, text: string | null): LockView {
  const base = file.slice(file.lastIndexOf('/') + 1);
  const empty: LockView = { file, direct: () => null, all: [], readable: false };
  if (text === null) return empty;
  try {
    if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return packageLock(file, JSON.parse(text));
    if (base === 'pnpm-lock.yaml') return pnpmLock(file, text);
    if (base === 'yarn.lock') return yarnLock(file, text);
    if (base === 'bun.lock') return bunLock(file, JSON.parse(stripJsonc(text)));
  } catch {
    return empty;
  }
  return empty;
}

function nonPublicHost(resolved: unknown): string | null {
  if (typeof resolved !== 'string' || !/^https?:\/\//.test(resolved)) return null;
  return PUBLIC_NPM.test(resolved) ? null : host(resolved);
}

function packageLock(file: string, j: any): LockView {
  const all: LockView['all'] = [];
  if (j.packages && typeof j.packages === 'object') {
    const pk = j.packages as Record<string, any>;
    for (const [k, v] of Object.entries(pk)) {
      const i = k.lastIndexOf('node_modules/');
      if (i < 0 || !v || v.link) continue;
      const name = v.name && !k.endsWith('/' + v.name) ? k.slice(i + 13) : k.slice(i + 13);
      if (typeof v.version === 'string')
        all.push({ name, version: v.version, resolvedHost: nonPublicHost(v.resolved), dev: !!v.dev });
    }
    return {
      file,
      all,
      readable: true,
      direct: (relDir, name) => {
        const local = relDir === '.' ? '' : relDir + '/';
        const e = pk[`${local}node_modules/${name}`] ?? pk[`node_modules/${name}`];
        if (!e) return null;
        if (e.link) return { version: null, resolvedHost: null };
        return { version: typeof e.version === 'string' ? e.version : null, resolvedHost: nonPublicHost(e.resolved) };
      },
    };
  }
  // lockfile v1: nested dependencies
  const walk = (deps: any, depth: number) => {
    if (!deps || depth > 40) return;
    for (const [name, v] of Object.entries<any>(deps)) {
      if (typeof v?.version === 'string' && !/^(file|link):/.test(v.version))
        all.push({ name, version: v.version, resolvedHost: nonPublicHost(v.resolved), dev: !!v.dev });
      walk(v?.dependencies, depth + 1);
    }
  };
  walk(j.dependencies, 0);
  return {
    file,
    all,
    readable: true,
    direct: (_relDir, name) => {
      const e = j.dependencies?.[name];
      return e
        ? {
            version: typeof e.version === 'string' && !/^(file|link):/.test(e.version) ? e.version : null,
            resolvedHost: nonPublicHost(e.resolved),
          }
        : null;
    },
  };
}

function unquote(s: string): string {
  return s.trim().replace(/^['"]|['"]$/g, '');
}

function pnpmLock(file: string, text: string): LockView {
  const all: LockView['all'] = [];
  const importers = new Map<string, Map<string, string>>();
  let section = '';
  let importer = '.';
  let depName: string | null = null;
  let pkgKey: { name: string; version: string } | null = null;
  const lines = text.split(/\r?\n/);
  const single = new Map<string, string>();
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const t = line.trim();
    if (indent === 0) {
      section = t.replace(/:.*$/, '');
      depName = null;
      pkgKey = null;
      continue;
    }
    if (section === 'importers') {
      if (indent === 2) {
        importer = unquote(t.replace(/:\s*$/, ''));
        if (!importers.has(importer)) importers.set(importer, new Map());
        continue;
      }
      if (indent === 4) {
        depName = null;
        continue;
      }
      if (indent === 6) {
        const m = /^(['"]?[^'":]+['"]?|'[^']+'|"[^"]+"):\s*(.*)$/.exec(t);
        if (!m) continue;
        depName = unquote(m[1]);
        if (m[2]) importers.get(importer)!.set(depName, m[2].trim()); // v5.4 style: name: version
        continue;
      }
      if (indent === 8 && depName) {
        const v = /^version:\s*(.+)$/.exec(t);
        if (v) importers.get(importer)!.set(depName, unquote(v[1]));
      }
      continue;
    }
    if (section === 'dependencies' || section === 'devDependencies' || section === 'optionalDependencies') {
      // lockfile v5 without importers: one project
      if (indent === 2) {
        const m = /^(['"]?[^'":]+['"]?):\s*(.+)$/.exec(t);
        if (m) single.set(unquote(m[1]), unquote(m[2]));
      }
      continue;
    }
    if (section === 'packages') {
      if (indent === 2) {
        const key = unquote(t.replace(/:\s*$/, '')).replace(/^\//, '').replace(/\(.*$/, '');
        pkgKey = null;
        if (/^(@[^/]+\/)?[^@/]+\/\d/.test(key)) {
          // v5: name/version_peer
          const i = key.lastIndexOf('/');
          pkgKey = { name: key.slice(0, i), version: key.slice(i + 1).replace(/_.*$/, '') };
        } else {
          const sp = splitAt(key);
          if (sp) pkgKey = { name: sp[0], version: sp[1] };
        }
        if (pkgKey) all.push({ name: pkgKey.name, version: pkgKey.version, resolvedHost: null, dev: false });
        continue;
      }
      if (indent === 4 && pkgKey) {
        const tb = /tarball:\s*['"]?([^'",}\s]+)/.exec(t);
        if (tb) all[all.length - 1].resolvedHost = nonPublicHost(tb[1]);
        if (/^dev:\s*true/.test(t)) all[all.length - 1].dev = true;
      }
    }
  }
  if (!importers.size && single.size) importers.set('.', single);
  return {
    file,
    all,
    readable: true,
    direct: (relDir, name) => {
      const v = importers.get(relDir)?.get(name);
      if (v === undefined) return null;
      if (/^(link|file|workspace):/.test(v)) return { version: null, resolvedHost: null };
      const ver = v.replace(/\(.*$/, '').replace(/_.*$/, '');
      return { version: /^\d/.test(ver) ? ver : null, resolvedHost: null };
    },
  };
}

function yarnLock(file: string, text: string): LockView {
  const all: LockView['all'] = [];
  const bySpec = new Map<string, { version: string; resolvedHost: string | null }>();
  let heads: string[] = [];
  let cur: { name: string; version: string; resolvedHost: string | null } | null = null;
  const flush = () => {
    if (cur && heads.length) {
      for (const h of heads) bySpec.set(h, { version: cur.version, resolvedHost: cur.resolvedHost });
      if (!/@(workspace|link|file|portal|patch):/.test(heads[0])) all.push({ ...cur, dev: false });
    }
    cur = null;
    heads = [];
  };
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      flush();
      if (line.startsWith('__metadata')) continue;
      heads = line.replace(/:\s*$/, '').split(/,\s*/).map(unquote);
      const sp = splitAt(heads[0]);
      cur = sp ? { name: sp[0], version: '', resolvedHost: null } : null;
      continue;
    }
    if (!cur) continue;
    const t = line.trim();
    const v = /^version:?\s+"?([^"\s]+)"?/.exec(t);
    if (v) {
      (cur as any).version = v[1];
      continue;
    }
    const r = /^resolved:?\s+"?([^"\s]+)"?/.exec(t);
    if (r) (cur as any).resolvedHost = nonPublicHost(r[1]);
  }
  flush();
  return {
    file,
    all: all.filter(x => x.version),
    readable: true,
    direct: (_relDir, name, spec) => bySpec.get(`${name}@${spec}`) ?? bySpec.get(`${name}@npm:${spec}`) ?? null,
  };
}

function bunLock(file: string, j: any): LockView {
  const all: LockView['all'] = [];
  const pk = (j.packages ?? {}) as Record<string, any>;
  for (const [k, v] of Object.entries(pk)) {
    if (!Array.isArray(v) || typeof v[0] !== 'string') continue;
    const sp = splitAt(v[0]);
    if (!sp || /^(workspace|link|file):/.test(sp[1])) continue;
    all.push({ name: sp[0], version: sp[1].replace(/^npm:/, ''), resolvedHost: nonPublicHost(v[1]), dev: false });
    void k;
  }
  return {
    file,
    all,
    readable: true,
    direct: (_relDir, name) => {
      const v = pk[name];
      if (!Array.isArray(v) || typeof v[0] !== 'string') return null;
      const sp = splitAt(v[0]);
      return sp && /^\d/.test(sp[1])
        ? { version: sp[1], resolvedHost: nonPublicHost(v[1]) }
        : { version: null, resolvedHost: null };
    },
  };
}

function findLock(src: FileSource, fileSet: Set<string>, dir: string, names: string[]): string | null {
  let d = dir;
  for (let i = 0; i < 8; i++) {
    for (const n of names) {
      const f = joinPath(d, n);
      if (fileSet.has(f)) return f;
    }
    if (d === '.') break;
    d = dirOf(d);
  }
  void src;
  return null;
}

function relTo(path: string, dir: string): string {
  if (dir === '.') return path;
  if (path === dir) return '.';
  return path.startsWith(dir + '/') ? path.slice(dir.length + 1) : path;
}

/** Line of a dependency key inside a section of package.json. */
function npmKeyLine(text: string, section: string, name: string): number {
  const s = text.indexOf(`"${section}"`);
  const i = text.indexOf(`"${name}"`, s < 0 ? 0 : s);
  return lineOfIndex(text, i >= 0 ? i : s);
}

// ---------------------------------------------------------------- Python

interface PyReq {
  name: string;
  spec: string;
  version: string | null;
  kind: DeclKind;
  extrasLine: number;
}

/** One PEP 508 requirement or requirements.txt line. */
export function parsePyRequirement(raw: string): PyReq | null {
  let s = raw
    .replace(/\s+#.*$/, '')
    .replace(/\s--hash[= ]\S+/g, '')
    .trim();
  s = s.replace(/^(-e|--editable)\s+/, '');
  if (!s || s.startsWith('#') || s.startsWith('-')) return null;
  const egg = /#egg=([\w.-]+)/.exec(s);
  if (/^(git\+|hg\+|svn\+|bzr\+)/.test(s))
    return egg ? { name: normalisePypi(egg[1]), spec: s, version: null, kind: 'git', extrasLine: 0 } : null;
  if (/^(https?|file):\/\//.test(s))
    return egg
      ? {
          name: normalisePypi(egg[1]),
          spec: s,
          version: null,
          kind: s.startsWith('file:') ? 'file' : 'url',
          extrasLine: 0,
        }
      : null;
  if (/^\.{0,2}\//.test(s)) return null;
  s = s.split(';')[0].trim();
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(s);
  if (!m) return null;
  const rest = m[3].trim();
  if (rest.startsWith('@')) {
    const url = rest.slice(1).trim();
    return {
      name: normalisePypi(m[1]),
      spec: url,
      version: null,
      kind: /^git\+/.test(url) ? 'git' : /^file:/.test(url) ? 'file' : 'url',
      extrasLine: 0,
    };
  }
  const spec = rest.replace(/^\(|\)$/g, '').replace(/\s+/g, '');
  const pin = /^===?([^,*;\s]+)$/.exec(spec);
  return { name: normalisePypi(m[1]), spec, version: pin ? pin[1] : null, kind: 'registry', extrasLine: 0 };
}

interface PyIndexConfig {
  privateAll: string | null;
  mixed: string | null;
}

function pipIndexes(lines: string[]): PyIndexConfig {
  const cfg: PyIndexConfig = { privateAll: null, mixed: null };
  for (const l of lines) {
    const t = l.trim();
    const i = /^(?:--index-url|-i)[\s=]+(\S+)/.exec(t);
    if (i && !PUBLIC_PYPI.test(i[1])) cfg.privateAll = host(i[1]);
    const x = /^--extra-index-url[\s=]+(\S+)/.exec(t);
    if (x && !PUBLIC_PYPI.test(x[1])) cfg.mixed = host(x[1]);
  }
  return cfg;
}

// ---------------------------------------------------------------- inventory

export function collectInventory(src: FileSource, files: string[] = src.list()): DepInventory {
  const fileSet = new Set(files);
  const decls: DepDecl[] = [];
  const issues: DepIssue[] = [];
  const manifests: string[] = [];
  const tracked = src.trackedFiles();
  const usable = files.filter(f => !SKIP_DIR.test(dirOf(f)));
  const localNpm = new Set<string>();
  const localPy = new Set<string>();
  const pkgJsons = usable.filter(f => /(^|\/)package\.json$/.test(f));
  const parsedPkg = new Map<string, any>();
  for (const f of pkgJsons) {
    try {
      const j = JSON.parse(src.readText(f) ?? '');
      parsedPkg.set(f, j);
      if (typeof j?.name === 'string') localNpm.add(j.name);
    } catch {
      /* broken manifest */
    }
  }
  for (const f of usable.filter(f => /(^|\/)pyproject\.toml$/.test(f))) {
    try {
      const n =
        (parseToml(src.readText(f) ?? '') as any)?.project?.name ??
        (parseToml(src.readText(f) ?? '') as any)?.tool?.poetry?.name;
      if (typeof n === 'string') localPy.add(normalisePypi(n));
    } catch {
      /* broken */
    }
  }

  // ---- npm
  const lockViews = new Map<string, LockView>();
  const lockDirect = new Set<string>();
  const view = (lf: string) => {
    let v = lockViews.get(lf);
    if (!v) {
      v = npmLock(lf, lf.endsWith('.lockb') ? null : src.readText(lf));
      lockViews.set(lf, v);
    }
    return v;
  };
  for (const [f, j] of parsedPkg) {
    if (!j || typeof j !== 'object') continue;
    const dir = dirOf(f);
    const text = src.readText(f) ?? '';
    const sections: Array<[string, boolean]> = [
      ['dependencies', false],
      ['devDependencies', true],
      ['optionalDependencies', false],
    ];
    const entries: Array<[string, string, string, boolean]> = [];
    for (const [sec, dev] of sections)
      for (const [n, s] of Object.entries(j[sec] ?? {})) if (typeof s === 'string') entries.push([sec, n, s, dev]);
    if (!entries.length) continue;
    manifests.push(f);
    const lockFile = findLock(src, fileSet, dir, NPM_LOCKS);
    const lv = lockFile ? view(lockFile) : null;
    if (lockFile && !manifests.includes(lockFile)) manifests.push(lockFile);
    const regs = readNpmRegistries(src, dir, '.');
    let registryDeps = 0;
    for (const [sec, n, s, dev] of entries) {
      const c = classifyNpmSpec(s);
      const name = c.kind === 'alias' ? c.target! : n;
      const line = npmKeyLine(text, sec, n);
      if (c.kind === 'git' || c.kind === 'url')
        issues.push({
          kind: c.kind,
          ecosystem: 'npm',
          file: f,
          line,
          name: n,
          detail: `${n} comes from ${c.kind === 'git' ? 'a git repository' : 'a URL'} (${s.slice(0, 80)}): no registry checks, and the content can change under the same reference`,
        });
      const isLocal =
        c.kind === 'workspace' ||
        c.kind === 'file' ||
        c.kind === 'link' ||
        (localNpm.has(name) && c.kind === 'registry' && !lv?.direct(relTo(dir, dirOf(lockFile!)), n, s)?.version);
      const kind: DeclKind = isLocal
        ? c.kind === 'registry'
          ? 'local'
          : c.kind
        : c.kind === 'alias'
          ? 'registry'
          : c.kind;
      if (kind === 'registry') {
        registryDeps++;
        if (/^(\*|latest|x|)$/i.test(c.range.trim()))
          issues.push({
            kind: 'wildcard',
            ecosystem: 'npm',
            file: f,
            line,
            name: n,
            detail: `${n} accepts any version ("${s}"): a new release, good or bad, is installed without review`,
          });
      }
      const res = lv && lockFile ? lv.direct(relTo(dir, dirOf(lockFile)), n, s) : null;
      const scope = name.startsWith('@') ? name.split('/')[0] : null;
      const priv = (scope && regs.scopes[scope]) || res?.resolvedHost || null;
      decls.push({
        ecosystem: 'npm',
        name,
        spec: c.range,
        version: res?.version ?? exactVersion(c.range),
        direct: true,
        dev,
        kind,
        file: f,
        line,
        privateRegistry: priv,
        mixedRegistry: !priv ? regs.defaultRegistry : null,
      });
      if (lockFile) lockDirect.add(`${lockFile}|${name}@${res?.version ?? ''}`);
    }
    if (registryDeps && !lockFile)
      issues.push({
        kind: 'no_lockfile',
        ecosystem: 'npm',
        file: f,
        line: 1,
        detail: `no lockfile next to ${f} or above it: every install may resolve different versions`,
      });
    if (lockFile && tracked && tracked.has(f) && !tracked.has(lockFile))
      issues.push({
        kind: 'lock_untracked',
        ecosystem: 'npm',
        file: lockFile,
        line: 1,
        detail: `${lockFile} is not tracked by git: deploys and CI install whatever versions resolve that day`,
      });
  }
  for (const [lf, lv] of lockViews) {
    const regs = readNpmRegistries(src, dirOf(lf), '.');
    const seen = new Set<string>();
    for (const p of lv.all) {
      const k = `${p.name}@${p.version}`;
      if (seen.has(k) || lockDirect.has(`${lf}|${k}`) || localNpm.has(p.name) || !/^\d/.test(p.version)) continue;
      seen.add(k);
      const scope = p.name.startsWith('@') ? p.name.split('/')[0] : null;
      const priv = (scope && regs.scopes[scope]) || p.resolvedHost || null;
      decls.push({
        ecosystem: 'npm',
        name: p.name,
        spec: p.version,
        version: p.version,
        direct: false,
        dev: p.dev,
        kind: 'registry',
        file: lf,
        line: 1,
        privateRegistry: priv,
        mixedRegistry: !priv ? regs.defaultRegistry : null,
      });
    }
  }

  // ---- Python
  const pyDirect = new Map<string, Set<string>>(); // lockfile -> direct names
  const addPy = (
    r: PyReq,
    file: string,
    line: number,
    dev: boolean,
    idx: PyIndexConfig,
    lockVersions: Map<string, string> | null,
    lockFile: string | null,
    pinnedIndex?: string | null,
  ) => {
    const isLocal = localPy.has(r.name) && r.kind === 'registry' && !lockVersions?.get(r.name);
    const kind: DeclKind = isLocal ? 'local' : r.kind;
    if (r.kind === 'git' || r.kind === 'url')
      issues.push({
        kind: r.kind,
        ecosystem: 'pypi',
        file,
        line,
        name: r.name,
        detail: `${r.name} comes from ${r.kind === 'git' ? 'a git repository' : 'a URL'}: no registry checks, and the content can change under the same reference`,
      });
    decls.push({
      ecosystem: 'pypi',
      name: r.name,
      spec: r.spec,
      version: lockVersions?.get(r.name) ?? r.version,
      direct: true,
      dev,
      kind,
      file,
      line,
      privateRegistry: pinnedIndex ?? idx.privateAll,
      mixedRegistry: pinnedIndex || idx.privateAll ? null : idx.mixed,
    });
    if (lockFile) {
      let s = pyDirect.get(lockFile);
      if (!s) {
        s = new Set();
        pyDirect.set(lockFile, s);
      }
      s.add(r.name);
    }
  };
  const pyLocks = new Map<
    string,
    {
      versions: Map<string, string>;
      hosts: Map<string, string | null>;
      all: Array<{ name: string; version: string; host: string | null }>;
    }
  >();
  const readPyLock = (lf: string) => {
    let v = pyLocks.get(lf);
    if (v) return v;
    v = { versions: new Map(), hosts: new Map(), all: [] };
    try {
      const text = src.readText(lf) ?? '';
      if (lf.endsWith('Pipfile.lock')) {
        const j = JSON.parse(text);
        for (const sec of ['default', 'develop'])
          for (const [n, e] of Object.entries<any>(j[sec] ?? {})) {
            const ver = typeof e?.version === 'string' ? e.version.replace(/^==/, '') : null;
            if (ver) {
              v.versions.set(normalisePypi(n), ver);
              v.all.push({ name: normalisePypi(n), version: ver, host: null });
            }
          }
      } else {
        const t = parseToml(text) as any;
        for (const p of (t.package ?? []) as any[]) {
          if (typeof p?.name !== 'string' || typeof p?.version !== 'string') continue;
          const srcInfo = p.source ?? {};
          if (srcInfo.editable || srcInfo.virtual || srcInfo.path || srcInfo.directory) continue;
          const reg =
            typeof srcInfo.registry === 'string'
              ? srcInfo.registry
              : typeof srcInfo.url === 'string' && srcInfo.type === 'legacy'
                ? srcInfo.url
                : null;
          const h = reg && !PUBLIC_PYPI.test(reg) ? host(reg) : null;
          const n = normalisePypi(p.name);
          v.versions.set(n, p.version);
          v.hosts.set(n, h);
          v.all.push({ name: n, version: p.version, host: h });
        }
      }
    } catch {
      /* unreadable lock */
    }
    pyLocks.set(lf, v);
    return v;
  };
  for (const f of usable.filter(
    f => /(^|\/)requirements[^/]*\.(txt|in)$/i.test(f) || /(^|\/)requirements\/[^/]+\.txt$/i.test(f),
  )) {
    const text = src.readText(f);
    if (!text) continue;
    const lines = text.split(/\r?\n/);
    const idx = pipIndexes(lines);
    let unpinned = 0,
      first = 0,
      count = 0;
    const dev = /dev|test|lint|doc/i.test(f.slice(f.lastIndexOf('/') + 1));
    lines.forEach((l, i) => {
      const r = parsePyRequirement(l.replace(/\\$/, ''));
      if (!r) return;
      count++;
      if (r.kind === 'registry' && !r.version) {
        unpinned++;
        if (!first) first = i + 1;
      }
      addPy(r, f, i + 1, dev, idx, null, null);
    });
    if (count) manifests.push(f);
    const lockNear = findLock(src, fileSet, dirOf(f), ['uv.lock', 'poetry.lock', 'Pipfile.lock', 'pdm.lock']);
    if (unpinned && !lockNear && !/\.in$/.test(f))
      issues.push({
        kind: 'unpinned',
        ecosystem: 'pypi',
        file: f,
        line: first,
        detail: `${unpinned} ${unpinned === 1 ? 'requirement' : 'requirements'} in ${f} ${unpinned === 1 ? 'is' : 'are'} not pinned with == and no lockfile exists: every install may resolve different versions`,
      });
  }
  for (const f of usable.filter(f => /(^|\/)pyproject\.toml$/.test(f))) {
    let t: any;
    const text = src.readText(f) ?? '';
    try {
      t = parseToml(text);
    } catch {
      continue;
    }
    const dir = dirOf(f);
    const lockFile = findLock(src, fileSet, dir, ['uv.lock', 'poetry.lock', 'pdm.lock']);
    const lock = lockFile && !lockFile.endsWith('pdm.lock') ? readPyLock(lockFile) : null;
    // index configuration (uv first-index and explicit indexes, Poetry sources)
    const idx: PyIndexConfig = { privateAll: null, mixed: null };
    const uvIdx = (t.tool?.uv?.index ?? []) as any[];
    const explicit = new Map<string, string>();
    for (const ix of uvIdx)
      if (typeof ix?.url === 'string' && !PUBLIC_PYPI.test(ix.url)) {
        if (ix.explicit) explicit.set(String(ix.name), host(ix.url));
        else idx.privateAll = idx.privateAll ?? host(ix.url);
      }
    if (typeof t.tool?.uv?.['index-url'] === 'string' && !PUBLIC_PYPI.test(t.tool.uv['index-url']))
      idx.privateAll = host(t.tool.uv['index-url']);
    for (const x of (t.tool?.uv?.['extra-index-url'] ?? []) as any[])
      if (typeof x === 'string' && !PUBLIC_PYPI.test(x)) idx.privateAll = idx.privateAll ?? host(x); // uv: first index wins, no confusion
    const uvSources = (t.tool?.uv?.sources ?? {}) as Record<string, any>;
    const poetrySources = (t.tool?.poetry?.source ?? []) as any[];
    const poetryNamed = new Map<string, string>();
    for (const s of poetrySources) {
      if (typeof s?.url !== 'string' || PUBLIC_PYPI.test(s.url)) continue;
      poetryNamed.set(String(s.name), host(s.url));
      const pr = String(s.priority ?? (s.default ? 'default' : s.secondary ? 'secondary' : 'primary'));
      if (pr === 'default' || pr === 'primary') idx.privateAll = idx.privateAll ?? host(s.url);
      else if (pr === 'supplemental' || pr === 'secondary') idx.mixed = idx.mixed ?? host(s.url);
    }
    const before = decls.length;
    const lineOfName = (name: string) => {
      const i = text.search(new RegExp(`["'\\s]${name.replace(/[-_.]/g, '[-_.]')}(?=[\\s\\[<>=!~;"',@]|$)`, 'im'));
      return lineOfIndex(text, i + 1);
    };
    const pep = (arr: unknown, dev: boolean) => {
      for (const s of Array.isArray(arr) ? arr : [])
        if (typeof s === 'string') {
          const r = parsePyRequirement(s);
          if (r) {
            const us = uvSources[r.name] ?? uvSources[s.split(/[\s[<>=!~;@]/)[0]];
            if (us?.workspace || us?.path) r.kind = 'local';
            if (us?.git) r.kind = 'git';
            addPy(
              r,
              f,
              lineOfName(r.name),
              dev,
              idx,
              lock?.versions ?? null,
              lockFile,
              us?.index ? (explicit.get(String(us.index)) ?? null) : (lock?.hosts.get(r.name) ?? null),
            );
          }
        }
    };
    pep(t.project?.dependencies, false);
    for (const v of Object.values(t.project?.['optional-dependencies'] ?? {})) pep(v, false);
    for (const v of Object.values(t['dependency-groups'] ?? {})) pep(v, true);
    for (const v of Object.values(t.tool?.uv?.['dev-dependencies'] ? { d: t.tool.uv['dev-dependencies'] } : {}))
      pep(v, true);
    const poetry = (tbl: any, dev: boolean) => {
      for (const [n, v] of Object.entries<any>(tbl ?? {})) {
        if (n.toLowerCase() === 'python') continue;
        const name = normalisePypi(n);
        let r: PyReq;
        if (typeof v === 'string')
          r = {
            name,
            spec: v,
            version: /^\d[\w.]*$/.test(v) ? v : (/^==\s*([\w.]+)$/.exec(v)?.[1] ?? null),
            kind: 'registry',
            extrasLine: 0,
          };
        else if (v && typeof v === 'object' && !Array.isArray(v))
          r = {
            name,
            spec: String(v.version ?? ''),
            version: /^\d[\w.]*$/.test(String(v.version ?? '')) ? String(v.version) : null,
            kind: v.git ? 'git' : v.path ? 'file' : v.url ? 'url' : 'registry',
            extrasLine: 0,
          };
        else continue;
        addPy(
          r,
          f,
          lineOfName(n),
          dev,
          idx,
          lock?.versions ?? null,
          lockFile,
          typeof v === 'object' && v?.source
            ? (poetryNamed.get(String(v.source)) ?? null)
            : (lock?.hosts.get(name) ?? null),
        );
      }
    };
    poetry(t.tool?.poetry?.dependencies, false);
    poetry(t.tool?.poetry?.['dev-dependencies'], true);
    for (const g of Object.values<any>(t.tool?.poetry?.group ?? {})) poetry(g?.dependencies, true);
    if (decls.length > before) {
      manifests.push(f);
      if (lockFile && !manifests.includes(lockFile)) manifests.push(lockFile);
      if (!lockFile && decls.slice(before).some(d => d.kind === 'registry' && !d.version))
        issues.push({
          kind: 'no_lockfile',
          ecosystem: 'pypi',
          file: f,
          line: 1,
          detail: `no uv.lock, poetry.lock or pdm.lock next to ${f}: every install may resolve different versions`,
        });
      if (lockFile && tracked && tracked.has(f) && !tracked.has(lockFile))
        issues.push({
          kind: 'lock_untracked',
          ecosystem: 'pypi',
          file: lockFile,
          line: 1,
          detail: `${lockFile} is not tracked by git`,
        });
    }
  }
  for (const f of usable.filter(f => /(^|\/)Pipfile$/.test(f))) {
    let t: any;
    try {
      t = parseToml(src.readText(f) ?? '');
    } catch {
      continue;
    }
    const text = src.readText(f) ?? '';
    const sources = ((t.source ?? []) as any[]).filter(s => typeof s?.url === 'string');
    const nonPublic = sources.filter(s => !PUBLIC_PYPI.test(s.url));
    const idx: PyIndexConfig = {
      privateAll: nonPublic.length && nonPublic.length === sources.length ? host(nonPublic[0].url) : null,
      mixed: nonPublic.length && nonPublic.length < sources.length ? host(nonPublic[0].url) : null,
    };
    const lockFile = fileSet.has(joinPath(dirOf(f), 'Pipfile.lock')) ? joinPath(dirOf(f), 'Pipfile.lock') : null;
    const lock = lockFile ? readPyLock(lockFile) : null;
    const before = decls.length;
    for (const [sec, dev] of [
      ['packages', false],
      ['dev-packages', true],
    ] as const) {
      for (const [n, v] of Object.entries<any>(t[sec] ?? {})) {
        const name = normalisePypi(n);
        const spec = typeof v === 'string' ? v : String(v?.version ?? '');
        const kind: DeclKind =
          typeof v === 'object' && v ? (v.git ? 'git' : v.path ? 'file' : v.file ? 'url' : 'registry') : 'registry';
        const i = text.search(new RegExp(`^\\s*"?${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"?\\s*=`, 'm'));
        addPy(
          { name, spec, version: /^==([\w.]+)$/.exec(spec)?.[1] ?? null, kind, extrasLine: 0 },
          f,
          lineOfIndex(text, i),
          dev,
          idx,
          lock?.versions ?? null,
          lockFile,
        );
      }
    }
    if (decls.length > before) {
      manifests.push(f);
      if (lockFile) manifests.push(lockFile);
    }
  }
  for (const [lf, lock] of pyLocks) {
    const direct = pyDirect.get(lf) ?? new Set();
    for (const p of lock.all) {
      if (direct.has(p.name) || localPy.has(p.name)) continue;
      decls.push({
        ecosystem: 'pypi',
        name: p.name,
        spec: p.version,
        version: p.version,
        direct: false,
        dev: false,
        kind: 'registry',
        file: lf,
        line: 1,
        privateRegistry: p.host,
        mixedRegistry: null,
      });
    }
  }
  return { manifests: [...new Set(manifests)], decls: dedupe(decls), issues };
}

function dedupe(decls: DepDecl[]): DepDecl[] {
  const seen = new Set<string>();
  const out: DepDecl[] = [];
  for (const d of decls) {
    const k = [d.ecosystem, d.name, d.version ?? '', d.file, d.line, d.direct].join('|');
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(d);
  }
  return out;
}

/** Explicit package names from the command line: npm:left-pad@1.3.0, pypi:requests==2.32.0, left-pad (npm by default). */
export function parsePackageArgs(args: string[]): { decls: DepDecl[]; errors: string[] } {
  const decls: DepDecl[] = [];
  const errors: string[] = [];
  for (const a of args) {
    const m = /^(npm|pypi):(.+)$/i.exec(a);
    const eco: Ecosystem = m ? (m[1].toLowerCase() as Ecosystem) : 'npm';
    const body = m ? m[2] : a;
    let name: string,
      version: string | null = null;
    if (eco === 'pypi') {
      const r = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*(?:==|@)\s*([\w.+!-]+))?$/.exec(body.trim());
      if (!r) {
        errors.push(`not a PyPI name: ${a}`);
        continue;
      }
      name = normalisePypi(r[1]);
      version = r[2] ?? null;
    } else {
      const sp = splitAt(body);
      if (sp && sp[0].length) {
        name = sp[0];
        version = sp[1] || null;
      } else name = body;
      if (!/^(@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/i.test(name)) {
        errors.push(`not an npm name: ${a}`);
        continue;
      }
    }
    decls.push({
      ecosystem: eco,
      name,
      spec: version ?? '',
      version,
      direct: true,
      dev: false,
      kind: 'registry',
      file: '<command line>',
      line: 0,
      privateRegistry: null,
      mixedRegistry: null,
    });
  }
  return { decls, errors };
}
