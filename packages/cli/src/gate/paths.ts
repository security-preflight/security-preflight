// Where the gate keeps per-user data (state, copied runtime, backups) and user config. Never inside a project.
//   data:   %LOCALAPPDATA%\security-preflight · ~/Library/Application Support/security-preflight · $XDG_DATA_HOME/security-preflight
//   config: %APPDATA%\security-preflight · ~/Library/Application Support/security-preflight · $XDG_CONFIG_HOME/security-preflight
// Overrides (tests, portable setups): SECURITY_PREFLIGHT_DATA_DIR, SECURITY_PREFLIGHT_CONFIG_DIR.
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { PRODUCT } from '../../../core/src/product';

/** Git Bash and Cygwin spell C:\x as /c/x or /cygdrive/c/x; Node on Windows needs the native form. */
export function nativePath(p: string, platform: NodeJS.Platform = process.platform): string {
  if (platform !== 'win32' || typeof p !== 'string') return p;
  const m = /^\/(?:cygdrive\/)?([a-zA-Z])(?:\/(.*))?$/.exec(p);
  return m ? `${m[1].toUpperCase()}:\\${(m[2] ?? '').replace(/\//g, '\\')}` : p;
}

/**
 * The canonical spelling of a path: absolute, symlinks and junctions resolved, Windows short names expanded, so that
 * two spellings of one folder compare equal and match the paths git reports. A path that does not exist yet keeps its
 * missing tail on the canonical spelling of its nearest existing ancestor.
 */
export function canonicalPath(p: string): string {
  if (typeof p !== 'string' || !p) return p;
  const full = path.resolve(p);
  let head = full;
  const tail: string[] = [];
  for (;;) {
    try {
      return path.join(fs.realpathSync.native(head), ...tail);
    } catch (e: any) {
      // the native call fails on some file systems for paths that exist: resolve the links without it
      if (e?.code !== 'ENOENT' && e?.code !== 'ENOTDIR') {
        try {
          return path.join(fs.realpathSync(head), ...tail);
        } catch {
          /* missing after all */
        }
      }
      const parent = path.dirname(head);
      if (parent === head) return full;
      tail.unshift(path.basename(head));
      head = parent;
    }
  }
}

/** realEnv gives `home` in its canonical spelling; dataDir and configDir give theirs whatever spelling `vars` use. */
export interface Env {
  home: string;
  platform: NodeJS.Platform;
  vars: NodeJS.ProcessEnv;
}

/** SECURITY_PREFLIGHT_HOME replaces the home folder (tests and portable setups): init then never touches the real one. */
export function realEnv(): Env {
  return {
    home: canonicalPath(process.env.SECURITY_PREFLIGHT_HOME || os.homedir()),
    platform: process.platform,
    vars: process.env,
  };
}

/** The data folder as the environment spells it. */
function dataDirAsSet(env: Env): string {
  const o = env.vars.SECURITY_PREFLIGHT_DATA_DIR;
  if (o) return path.resolve(o);
  if (env.platform === 'win32')
    return path.join(env.vars.LOCALAPPDATA || path.join(env.home, 'AppData', 'Local'), PRODUCT.name);
  if (env.platform === 'darwin') return path.join(env.home, 'Library', 'Application Support', PRODUCT.name);
  return path.join(env.vars.XDG_DATA_HOME || path.join(env.home, '.local', 'share'), PRODUCT.name);
}

/** The config folder as the environment spells it. */
function configDirAsSet(env: Env): string {
  const o = env.vars.SECURITY_PREFLIGHT_CONFIG_DIR;
  if (o) return path.resolve(o);
  if (env.platform === 'win32')
    return path.join(env.vars.APPDATA || path.join(env.home, 'AppData', 'Roaming'), PRODUCT.name);
  if (env.platform === 'darwin') return path.join(env.home, 'Library', 'Application Support', PRODUCT.name);
  return path.join(env.vars.XDG_CONFIG_HOME || path.join(env.home, '.config'), PRODUCT.name);
}

export function dataDir(env: Env = realEnv()): string {
  return canonicalPath(dataDirAsSet(env));
}

export function configDir(env: Env = realEnv()): string {
  return canonicalPath(configDirAsSet(env));
}

/**
 * The data and config folders in both spellings a command line may name them by: canonical, and as the environment
 * sets them. For matching command text, which cannot be resolved on disk.
 */
export function ownDirSpellings(env: Env = realEnv()): string[] {
  return [...new Set([dataDir(env), configDir(env), dataDirAsSet(env), configDirAsSet(env)])];
}

/** The key of a project's state: the same for every spelling of its root. */
export function rootKey(root: string): string {
  const norm = canonicalPath(root).replace(/\\/g, '/').replace(/\/+$/, '');
  return createHash('sha1')
    .update(process.platform === 'win32' ? norm.toLowerCase() : norm)
    .digest('hex')
    .slice(0, 20);
}

export function stateFile(root: string, env?: Env): string {
  return path.join(dataDir(env), 'state', rootKey(root), 'state.json');
}

const MANIFESTS = [
  'package.json',
  'pyproject.toml',
  'requirements.txt',
  'Pipfile',
  'setup.py',
  'wrangler.toml',
  'wrangler.json',
  'wrangler.jsonc',
  'vercel.json',
  'netlify.toml',
  'firebase.json',
  'fly.toml',
  'deno.json',
  'deno.jsonc',
];

function exists(p: string): boolean {
  try {
    fs.statSync(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Project root: nearest ancestor with .git, else the nearest with a manifest or platform config, else cwd. Always in
 * the canonical spelling, so every spelling of a folder leads to the same root, state and settings.
 */
export function projectRoot(cwd: string): string {
  const start = canonicalPath(cwd);
  let manifestDir: string | null = null;
  let d = start;
  for (let i = 0; i < 64; i++) {
    if (exists(path.join(d, '.git'))) return d;
    if (!manifestDir && MANIFESTS.some(m => exists(path.join(d, m)))) manifestDir = d;
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return manifestDir ?? start;
}

/**
 * Is `cwd` a project that says so: a folder with a manifest or platform config itself, or a folder inside a git
 * repository? A stray manifest in some ancestor (a package.json in a temp or home folder) does not count.
 */
export function hasProjectMarker(cwd: string): boolean {
  let d = path.resolve(cwd);
  if (MANIFESTS.some(m => exists(path.join(d, m)))) return true;
  for (let i = 0; i < 64; i++) {
    if (exists(path.join(d, '.git'))) return true;
    const up = path.dirname(d);
    if (up === d) return false;
    d = up;
  }
  return false;
}

/**
 * A home folder or a drive root is not a project (the tree limit is checked by the ship gate). `root` comes from
 * projectRoot and the home folder from the Env, both canonical.
 */
export function isProjectRoot(root: string, env: Env = realEnv()): boolean {
  const r = path.resolve(root);
  if (path.dirname(r) === r) return false;
  const norm = (p: string) => (env.platform === 'win32' ? p.toLowerCase() : p).replace(/[\\/]+$/, '');
  if (norm(r) === norm(path.resolve(env.home))) return false;
  return true;
}

let tmpSeq = 0;
export function writeAtomic(file: string, text: string): boolean {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.${Date.now()}.${tmpSeq++}.tmp`;
    fs.writeFileSync(tmp, text);
    try {
      fs.renameSync(tmp, file);
    } catch {
      try {
        fs.unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function readJson<T>(file: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')) as T;
  } catch {
    return null;
  }
}
