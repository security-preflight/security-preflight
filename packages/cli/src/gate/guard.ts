// Does a path named by a shell command (rm, mv, sed -i, tee, > …) hold our entries or our data? The classifier
// found the candidates by name; this resolves them (~, $HOME, %USERPROFILE%, $env:LOCALAPPDATA …) and reads the files.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { clean, q } from '../../../core/src/gate/messages';
import { guardedKind, hasOurEntries } from '../../../core/src/gate/weaken';
import { canonicalPath, configDir, dataDir, type Env } from './paths';

const MAX_READ = 2 * 1024 * 1024;

function readSmall(p: string): string | null {
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > MAX_READ) return null;
    return fs.readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}

function envVar(env: Env, name: string): string | undefined {
  const k = Object.keys(env.vars).find(x => x.toLowerCase() === name.toLowerCase());
  return k ? env.vars[k] : undefined;
}

/** Expand the variables people use for home and app-data folders; null when something else stays unexpanded. */
export function expandPath(raw: string, cwd: string, env: Env): string | null {
  let p = raw.trim().replace(/^["']|["']$/g, '');
  const home = env.home;
  const local = envVar(env, 'LOCALAPPDATA') ?? path.join(home, 'AppData', 'Local');
  const roaming = envVar(env, 'APPDATA') ?? path.join(home, 'AppData', 'Roaming');
  const xdgData = envVar(env, 'XDG_DATA_HOME') ?? path.join(home, '.local', 'share');
  const xdgConfig = envVar(env, 'XDG_CONFIG_HOME') ?? path.join(home, '.config');
  const table: Array<[RegExp, string]> = [
    [/^~(?=$|[\\/])/, home],
    [/^(\$HOME|\$\{HOME\}|\$env:(USERPROFILE|HOME)|%USERPROFILE%|%HOME%)(?=$|[\\/])/i, home],
    [/^(\$env:LOCALAPPDATA|%LOCALAPPDATA%|\$LOCALAPPDATA)(?=$|[\\/])/i, local],
    [/^(\$env:APPDATA|%APPDATA%|\$APPDATA)(?=$|[\\/])/i, roaming],
    [/^(\$XDG_DATA_HOME|\$\{XDG_DATA_HOME\})(?=$|[\\/])/, xdgData],
    [/^(\$XDG_CONFIG_HOME|\$\{XDG_CONFIG_HOME\})(?=$|[\\/])/, xdgConfig],
  ];
  for (const [re, v] of table)
    if (re.test(p)) {
      p = p.replace(re, v.replace(/\$/g, '$$$$'));
      break;
    }
  if (/[$%`*?]/.test(p)) return null;
  // Git Bash spells C:\x as /c/x
  const m = process.platform === 'win32' ? /^\/(?:cygdrive\/)?([a-zA-Z])(\/.*)?$/.exec(p) : null;
  if (m) p = `${m[1].toUpperCase()}:${(m[2] ?? '\\').replace(/\//g, '\\')}`;
  return path.resolve(cwd, p);
}

const norm = (p: string, env: Env) => {
  const r = path.resolve(p).replace(/[\\/]+$/, '');
  return env.platform === 'win32' ? r.toLowerCase() : r;
};
const inside = (a: string, b: string) => a === b || a.startsWith(b + path.sep) || a.startsWith(b + '/');

/** Files inside a folder that can hold our entries (.claude, .cursor, .git, .git/hooks). */
function filesUnder(dir: string): string[] {
  const b = path.basename(dir).toLowerCase();
  if (b === '.claude') return ['settings.json', 'settings.local.json'].map(f => path.join(dir, f));
  if (b === '.cursor') return [path.join(dir, 'hooks.json')];
  if (b === 'hooks' && path.basename(path.dirname(dir)).toLowerCase() === '.git')
    return ['pre-commit', 'pre-push'].map(f => path.join(dir, f));
  if (b === '.git') return ['pre-commit', 'pre-push'].map(f => path.join(dir, 'hooks', f));
  return [];
}

/** What a destructive command on `raw` would remove of ours (for the ask), or null. */
export function guardedHit(raw: string, cwd: string, env: Env): string | null {
  const shown = clean(raw, 120);
  const named = expandPath(raw, cwd, env);
  // folders are compared in their canonical spelling; settings files are recognised by name in either spelling
  const abs = named ? canonicalPath(named) : null;
  const dirs: Array<[string, string]> = [
    [dataDir(env), 'data folder (state, the copied runtime the hooks run)'],
    [configDir(env), 'config folder (gate settings)'],
  ];
  if (abs) {
    const a = norm(abs, env);
    for (const [d, label] of dirs) {
      const nd = norm(d, env);
      if (inside(a, nd) || inside(nd, a)) return `${q(shown)} (Security Preflight's ${label})`;
    }
  }
  // the file itself, or the settings files inside a folder; an unexpandable path is checked at the places it can mean
  const candidates: string[] = [];
  if (named && abs) candidates.push(...new Set([named, abs]));
  else {
    const tail = raw
      .replace(/\\/g, '/')
      .split('/')
      .filter(Boolean)
      .slice(-2)
      .join('/')
      .replace(/^["']|["']$/g, '');
    candidates.push(path.join(env.home, tail), path.resolve(cwd, tail));
  }
  for (const c of candidates) {
    const files = guardedKind(c) ? [c] : filesUnder(c);
    for (const f of files)
      if (hasOurEntries(readSmall(f))) return `${q(shown)}, which holds Security Preflight's hook entries`;
  }
  return null;
}
