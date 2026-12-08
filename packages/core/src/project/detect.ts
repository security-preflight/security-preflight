// Find projects under the scan root, choose their packs, entry points and reachable code.
import type { FileSource } from './source';
import { parseWrangler, WRANGLER_FILES, type WranglerConfig } from './wrangler';

export const CODE_EXT = /\.(m?js|cjs|jsx|tsx?|mts|cts)$/i;

export interface Project {
  root: string;
  name: string;
  packs: string[];
  /** The config Wrangler deploys: the user's file, or the generated file a framework adapter redirects to. */
  wrangler: WranglerConfig | null;
  /** The user's own config file (the same object as wrangler unless a redirect is followed). */
  userConfig: WranglerConfig | null;
  /** Directory of the deployed config: main, assets and site paths are relative to it. */
  configDir: string;
  kind: 'worker' | 'pages' | 'none';
  files: string[];
  codeFiles: string[];
  entries: string[];
  entryNote: string;
  reachable: Set<string>;
  /** Directories served as static files (relative to scan root). */
  publicDirs: string[];
  /** The Workers/Pages assets directory, relative to scan root. */
  assetsDir: string | null;
}

export function dirOf(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '.' : p.slice(0, i);
}
export function joinPath(a: string, b: string): string {
  const parts = (a === '.' ? [] : a.split('/')).concat(b.replace(/\\/g, '/').split('/'));
  const out: string[] = [];
  for (const s of parts) {
    if (!s || s === '.') continue;
    if (s === '..') {
      if (out.length && out[out.length - 1] !== '..') out.pop();
      else out.push('..');
      continue;
    }
    out.push(s);
  }
  return out.length ? out.join('/') : '.';
}
export function under(path: string, dir: string): boolean {
  return dir === '.' || path === dir || path.startsWith(dir + '/');
}
export function rel(path: string, root: string): string {
  return root === '.' ? path : path.slice(root.length + 1);
}

const BUILD_DIRS = /(^|\/)(dist|build|out|\.output|\.vercel|\.svelte-kit|\.next)(\/|$)/;
const SOURCE_ENTRY_CANDIDATES = [
  'src/index.ts',
  'src/index.tsx',
  'src/index.js',
  'src/index.mjs',
  'src/index.jsx',
  'src/worker.ts',
  'src/worker.js',
  'src/_worker.ts',
  'src/_worker.js',
  'src/server.ts',
  'src/server.js',
  'worker.js',
  'worker.ts',
  'index.js',
  'index.ts',
  'worker/index.ts',
  'worker/index.js',
  'server/index.ts',
  'server/index.js',
  'app/server.ts',
  'app/server.tsx',
];

export function detectProjects(src: FileSource, files: string[]): Project[] {
  // Choose one config per directory: wrangler.json > wrangler.jsonc > wrangler.toml (as Wrangler does).
  const byDir = new Map<string, string>();
  for (const f of files) {
    const base = f.slice(f.lastIndexOf('/') + 1);
    if (!WRANGLER_FILES.includes(base)) continue;
    // configs generated into build output (dist/server/wrangler.json from framework adapters) are not projects
    if (BUILD_DIRS.test(dirOf(f))) continue;
    const d = dirOf(f);
    const cur = byDir.get(d);
    if (!cur || WRANGLER_FILES.indexOf(base) < WRANGLER_FILES.indexOf(cur.slice(cur.lastIndexOf('/') + 1)))
      byDir.set(d, f);
  }
  const roots = new Set<string>(['.', ...byDir.keys()]);
  const projects: Project[] = [];
  for (const root of [...roots].sort((a, b) => a.length - b.length || a.localeCompare(b))) {
    const cfgFile = byDir.get(root) ?? null;
    const userConfig = cfgFile ? parseWrangler(cfgFile, src.readText(cfgFile) ?? '') : null;
    const redirect = findRedirect(src, root);
    const wrangler = redirect?.config ?? userConfig;
    projects.push({
      root,
      name: wrangler?.name || (root === '.' ? src.label.split(/[\\/]/).pop() || '.' : root.split('/').pop()!),
      packs: wrangler ? ['universal', 'cloudflare'] : ['universal'],
      wrangler,
      userConfig,
      configDir: redirect ? dirOf(redirect.config.file) : root,
      kind: wrangler ? (wrangler.pagesOutputDir ? 'pages' : 'worker') : 'none',
      files: [],
      codeFiles: [],
      entries: [],
      entryNote: '',
      reachable: new Set(),
      publicDirs: [],
      assetsDir: null,
    });
  }
  // Assign each file to the deepest project root containing it.
  const sorted = [...projects].sort((a, b) => b.root.length - a.root.length);
  for (const f of files) {
    const p = sorted.find(pr => under(f, pr.root));
    if (!p) continue;
    p.files.push(f);
    if (CODE_EXT.test(f) && !/\.d\.[mc]?ts$/.test(f)) p.codeFiles.push(f);
  }
  const fileSet = new Set(files);
  for (const p of projects) resolveEntries(src, p, fileSet);
  // Drop an empty root project when sub-projects exist and the root holds nothing of its own.
  return projects.filter(p => !(p.root === '.' && p.files.length === 0 && projects.length > 1));
}

/** Where Wrangler reads a redirect, from the working directory up the tree. */
export const REDIRECT_FILE = '.wrangler/deploy/config.json';

/**
 * Framework adapters (Astro and others) write .wrangler/deploy/config.json = { "configPath": "<path>" }. Wrangler looks for it
 * from the working directory up the tree and, for deploy, dev, versions upload/deploy and pages deploy, uses the config at
 * configPath (relative to the redirect file) instead of the user's file. Verified against the Wrangler configuration docs
 * ("Generated Wrangler configuration"). The scan assumes Wrangler runs from the project directory.
 */
export function findRedirect(src: FileSource, root: string): { file: string; config: WranglerConfig } | null {
  let dir = root;
  for (let i = 0; i < 12; i++) {
    const rf = joinPath(dir, REDIRECT_FILE);
    const t = src.readText(rf);
    if (t) {
      let target: string | null = null;
      try {
        const j = JSON.parse(t.replace(/^\uFEFF/, ''));
        if (j && typeof j.configPath === 'string') target = joinPath(joinPath(dir, '.wrangler/deploy'), j.configPath);
      } catch {
        /* not a redirect */
      }
      if (target && !target.startsWith('..')) {
        const ct = src.readText(target);
        if (ct !== null) return { file: rf, config: parseWrangler(target, ct) };
      }
      return null;
    }
    if (dir === '.') break;
    dir = dirOf(dir);
  }
  return null;
}

function resolveEntries(src: FileSource, p: Project, fileSet: Set<string>): void {
  const w = p.wrangler;
  const at = (x: string) => joinPath(p.root, x);
  // Paths inside a Wrangler config are relative to the config file's directory.
  const atCfg = (x: string) => joinPath(p.configDir, x);
  if (w?.assets) {
    p.assetsDir = atCfg(w.assets.directory);
    p.publicDirs.push(p.assetsDir);
  }
  if (w?.pagesOutputDir) {
    p.assetsDir = atCfg(w.pagesOutputDir);
    p.publicDirs.push(p.assetsDir);
  }
  if (w?.site) p.publicDirs.push(atCfg(w.site));
  for (const d of ['public', 'static', 'www']) {
    const full = at(d);
    if (p.files.some(f => under(f, full)) && !p.publicDirs.includes(full)) p.publicDirs.push(full);
  }

  const entries: string[] = [];
  const notes: string[] = [];
  const isBuilt = (f: string) => BUILD_DIRS.test(rel(f, p.root)) || (p.assetsDir !== null && under(f, p.assetsDir));
  if (w?.main) {
    const m = atCfg(w.main);
    if (fileSet.has(m) && !isBuilt(m)) {
      entries.push(m);
      notes.push('main');
    } else notes.push(`main ${w.main} is build output or missing; using source entry`);
  }
  // Pages Functions
  const fnDir = at('functions');
  for (const f of p.codeFiles) if (under(f, fnDir) && p.kind === 'pages') entries.push(f);
  if (p.kind === 'pages' && p.assetsDir) {
    const wj = joinPath(p.assetsDir, '_worker.js');
    if (fileSet.has(wj) && src.size(wj) < 400_000 && !looksBundled(src.readText(wj))) entries.push(wj);
  }
  if (!entries.length) {
    for (const c of SOURCE_ENTRY_CANDIDATES) {
      const f = at(c);
      if (fileSet.has(f)) {
        entries.push(f);
        notes.push(`source entry ${c}`);
        break;
      }
    }
  }
  p.entries = [...new Set(entries)];
  if (p.userConfig && w && p.userConfig !== w)
    notes.unshift(`deployed config ${w.file} (redirected by ${REDIRECT_FILE})`);
  p.entryNote = notes.join('; ');
}

function looksBundled(t: string | null): boolean {
  if (!t) return true;
  return /\/\/ node_modules\/|__toESM|__commonJS|var __defProp/.test(t.slice(0, 20000));
}

const RESOLVE_EXT = [
  '',
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.jsx',
  '.mts',
  '.cjs',
  '/index.ts',
  '/index.tsx',
  '/index.js',
  '/index.mjs',
];

export function resolveImport(from: string, spec: string, fileSet: Set<string>): string | null {
  if (!spec.startsWith('.')) return null;
  const base = joinPath(dirOf(from), spec);
  for (const ext of RESOLVE_EXT) {
    const c = base + ext;
    if (fileSet.has(c)) return c;
  }
  // TS ESM style: './x.js' that is really './x.ts'
  const m = /\.(m?js|jsx)$/.exec(base);
  if (m) {
    const stem = base.slice(0, -m[0].length);
    for (const ext of ['.ts', '.tsx', '.mts']) if (fileSet.has(stem + ext)) return stem + ext;
  }
  return null;
}
