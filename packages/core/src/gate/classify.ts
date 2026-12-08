// Classifier: a pure function from a shell command to zero or more actions. It never executes, expands or
// guesses. What it cannot read it does not judge. The only outside input is an injected reader for package.json
// (to follow `npm run <script>` one level).

import type { Action, Dialect, Ecosystem, Spec } from './types';
import { tokenize, type Cmd, type Item, type Word } from './shell';
import { PRODUCT } from '../product';
import SHIP from './data/ship-commands.json';
import { ENV_VAR_RE_G, WEAKEN_DATA as WD, guardedKind } from './weaken';

export interface ClassifyEnv {
  cwd: string;
  dialect?: Dialect;
  /** Read a small text file by absolute path (package.json for `npm run`); null when missing. */
  readFile?: (absPath: string) => string | null;
  /** Absolute paths of our data and config folders: a command that deletes or rewrites them weakens the gate. */
  guarded?: string[];
}

interface ShipEntry {
  tool: string;
  bin: string[];
  args: string[];
  bare?: boolean;
  target: 'production' | 'preview' | 'unknown';
  production?: string[];
  preview?: string[];
  notShip?: string[];
  requireAny?: string[];
  config?: string[];
  doc: string;
}
export const SHIP_COMMANDS: ShipEntry[] = (SHIP as { commands: ShipEntry[] }).commands;
const SHIP_BINS = new Set(SHIP_COMMANDS.flatMap(s => s.bin));

// ---------- paths (both separators; no Node APIs) ----------

function isWin(p: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(p) || p.startsWith('\\\\');
}
export function isAbsolutePath(p: string): boolean {
  return p.startsWith('/') || isWin(p) || p.startsWith('\\');
}

/** Join and normalise; keeps the base's separator style. */
export function joinPath(base: string, rel: string): string {
  if (!rel) return base;
  if (isAbsolutePath(rel)) return normalise(rel);
  return normalise(base.replace(/[\\/]+$/, '') + '/' + rel);
}

function normalise(p: string): string {
  const win = isWin(p) || /^\\/.test(p);
  const unc = p.startsWith('\\\\') || p.startsWith('//');
  const parts = p.replace(/\\/g, '/').split('/');
  const head = unc ? '//' + parts.slice(2, 4).join('/') : /^[A-Za-z]:$/.test(parts[0]) ? parts[0] : '';
  const rest = unc ? parts.slice(4) : parts.slice(head ? 1 : 0);
  const out: string[] = [];
  for (const s of rest) {
    if (!s || s === '.') continue;
    if (s === '..') {
      out.pop();
      continue;
    }
    out.push(s);
  }
  const joined = (head ? head : '') + '/' + out.join('/');
  return win ? joined.replace(/\//g, '\\') : joined;
}

function baseName(p: string): string {
  const s = p.replace(/[\\/]+$/, '');
  return s.slice(Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\')) + 1);
}

/** Executable name: basename, lower case, without .cmd/.exe/.bat/.ps1. */
function exeName(w: Word | undefined): string | null {
  if (!w || w.dynamic) return null;
  return baseName(w.text)
    .toLowerCase()
    .replace(/\.(cmd|exe|bat|ps1|com)$/, '');
}

// ---------- package specs ----------

const NPM_NAME = /^(@[a-z0-9][\w.~-]*\/)?[a-z0-9_][\w.~-]*$/i;
const PYPI_NAME = /^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/;

function pathLike(t: string): boolean {
  return /^(\.{1,2}([\\/]|$)|[\\/~]|[A-Za-z]:[\\/])/.test(t) || /\.(tgz|tar\.gz|whl|zip|tar)$/i.test(t);
}

export function npmSpec(raw: string): Spec | null {
  const t = raw.trim();
  if (!t) return null;
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/i.test(t))
    return { raw, name: null, version: null, range: null, source: 'git' };
  if (/^https?:\/\//i.test(t)) return { raw, name: null, version: null, range: null, source: 'url' };
  if (/^(file:|link:|workspace:)/i.test(t) || pathLike(t))
    return { raw, name: null, version: null, range: null, source: 'path' };
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(t) && !t.startsWith('@'))
    return { raw, name: null, version: null, range: null, source: 'git' };
  let name = t,
    range: string | null = null;
  const at = t.indexOf('@', t.startsWith('@') ? 1 : 0);
  if (at > 0) {
    name = t.slice(0, at);
    range = t.slice(at + 1) || null;
  }
  // alias: name@npm:real@1
  if (range && /^npm:/i.test(range)) return npmSpec(range.slice(4));
  if (!NPM_NAME.test(name) || name.length > 214) return null;
  const version = range && /^v?\d+\.\d+\.\d+([-+][\w.+-]*)?$/.test(range) ? range.replace(/^v/, '') : null;
  return { raw, name, version, range: version ? null : range, source: 'registry' };
}

export function pypiSpec(raw: string): Spec | null {
  const t = raw.trim();
  if (!t) return null;
  if (/^git\+/i.test(t) || / @ git\+/.test(t)) return { raw, name: null, version: null, range: null, source: 'git' };
  if (/^https?:\/\//i.test(t) || / @ https?:/.test(t))
    return { raw, name: null, version: null, range: null, source: 'url' };
  if (pathLike(t) || /^\.{1,2}\[/.test(t)) return { raw, name: null, version: null, range: null, source: 'path' };
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/.exec(t);
  if (!m || !PYPI_NAME.test(m[1])) return null;
  const rest = m[3].replace(/;.*$/, '').trim();
  const exact = /^===?\s*([\w.!+-]+)$/.exec(rest);
  if (rest && !exact && !/^[<>=!~,\s\w.*+-]+$/.test(rest)) return null;
  // PEP 503 normalised name: what the registry and OSV use
  const name = m[1].toLowerCase().replace(/[-_.]+/g, '-');
  return { raw, name, version: exact ? exact[1] : null, range: exact ? null : rest || null, source: 'registry' };
}

// ---------- flags ----------

/** Split argv into flags and positionals; flags in `valued` take the next word. */
function parseFlags(
  words: Word[],
  valued: Set<string>,
): { flags: Map<string, string | true>; pos: Word[]; afterDashDash: Word[] } {
  const flags = new Map<string, string | true>();
  const pos: Word[] = [];
  let afterDashDash: Word[] = [];
  for (let i = 0; i < words.length; i++) {
    const t = words[i].text;
    if (t === '--' && !words[i].quoted) {
      afterDashDash = words.slice(i + 1);
      break;
    }
    if (t.startsWith('-') && t.length > 1 && !words[i].quoted) {
      const eq = t.indexOf('=');
      if (eq > 0) {
        flags.set(t.slice(0, eq), t.slice(eq + 1));
        continue;
      }
      if (valued.has(t) && i + 1 < words.length) {
        flags.set(t, words[i + 1].dynamic ? '$' : words[i + 1].text);
        i++;
        continue;
      }
      flags.set(t, true);
      continue;
    }
    pos.push(words[i]);
  }
  return { flags, pos, afterDashDash };
}

function hostOf(url: string): string | null {
  const m = /^[a-z][\w+.-]*:\/\/(?:[^@/\s]*@)?([^/:\s?#]+)/i.exec(url);
  return m ? m[1].toLowerCase() : null;
}

// ---------- the classifier ----------

interface Ctx {
  env: ClassifyEnv;
  actions: Action[];
  /** git add paths seen earlier in this command line (for the commit gate). */
  adds: string[];
  depth: number;
  scriptDepth: number;
}

const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish']);
const PS_SHELLS = new Set(['powershell', 'pwsh']);
const DOWNLOADERS = /^(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch|http|aria2c)$/;
const INTERPRETERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'fish',
  'python',
  'python3',
  'py',
  'node',
  'perl',
  'ruby',
  'php',
  'iex',
  'invoke-expression',
  'powershell',
  'pwsh',
  'cmd',
  'deno',
  'bun',
]);
const MAX_DEPTH = 3;

/** Classify one command line. Never throws. */
export function classify(command: string, env: ClassifyEnv): Action[] {
  const ctx: Ctx = { env, actions: [], adds: [], depth: 0, scriptDepth: 0 };
  try {
    run(ctx, command, env.dialect ?? 'posix', env.cwd);
  } catch {
    /* total: whatever was found so far */
  }
  return ctx.actions;
}

function run(ctx: Ctx, command: string, dialect: Dialect, cwd: string): void {
  const items = tokenize(command, dialect);
  walk(ctx, items, cwd, dialect, command);
}

function walk(ctx: Ctx, items: Item[], startCwd: string, dialect: Dialect, raw: string): void {
  let cwd = startCwd;
  const stack: string[] = [];
  const pushd: string[] = [];
  let pipeline: Cmd[] = [];
  const flushPipeline = () => {
    if (pipeline.length > 1) fetchExecPipeline(ctx, pipeline);
    if (pipeline.length) persistCheck(ctx, pipeline, cwd);
    pipeline = [];
  };
  // cmd: `for %p in (a b) do …`: the parenthesised set is data, not a command
  let skipGroup = 0;
  let skipNext = false;
  for (const it of items) {
    if (skipGroup) {
      if (it.t === 'open') skipGroup++;
      else if (it.t === 'close') skipGroup--;
      continue;
    }
    if (it.t === 'open') {
      if (skipNext) {
        skipNext = false;
        skipGroup = 1;
        continue;
      }
      stack.push(cwd);
      flushPipeline();
      continue;
    }
    skipNext = false;
    if (it.t === 'close') {
      cwd = stack.pop() ?? cwd;
      flushPipeline();
      continue;
    }
    if (it.t === 'op') {
      if (it.op !== '|') flushPipeline();
      continue;
    }
    if (
      dialect === 'cmd' &&
      exeName(it.words[0]) === 'for' &&
      it.words[it.words.length - 1]?.text.toLowerCase() === 'in'
    ) {
      skipNext = true;
      continue;
    }
    pipeline.push(it);
    for (const sub of it.subs) walk(ctx, sub, cwd, dialect, '');
    cwd = command(ctx, it, cwd, dialect, pushd);
  }
  flushPipeline();
  // PowerShell: iex (irm https://…), iex ((New-Object Net.WebClient).DownloadString('…'))
  if (dialect === 'powershell' || /\b(iex|invoke-expression)\b/i.test(raw)) {
    const m =
      /\b(?:iex|invoke-expression)\b[\s(]*\(?\s*(?:(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b|\(\s*new-object\s+(?:system\.)?net\.webclient\s*\)\s*\.downloadstring\s*\()\s*['"]?([^\s'")]+)/i.exec(
        raw,
      );
    const m2 =
      /(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|]*?['"]?(https?:\/\/[^\s'")|]+)[^|]*\|\s*(?:iex|invoke-expression)\b/i.exec(
        raw,
      );
    const url = m?.[1] ?? m2?.[1];
    if (url && !ctx.actions.some(a => a.kind === 'fetch_exec'))
      ctx.actions.push({ kind: 'fetch_exec', url, host: hostOf(url) ?? undefined });
  }
}

/** Shell keywords that come before a command: `if true; then npm i x; fi`, `for p in a; do npm i $p; done`, `! cmd`. */
const KEYWORDS = new Set(['then', 'else', 'elif', 'elseif', 'do', '!', 'if', 'while', 'until']);
const XARGS_VALUED = new Set([
  '-n',
  '-P',
  '-L',
  '-l',
  '-d',
  '-E',
  '-e',
  '-s',
  '-a',
  '--max-args',
  '--max-procs',
  '--max-lines',
  '--delimiter',
  '--eof',
  '--max-chars',
  '--arg-file',
  '-j',
  '--jobs',
  '-S',
  '--sshlogin',
  '--delay',
  '--timeout',
  '--joblog',
  '--results',
]);
const DYN: Word = { text: '$…', dynamic: true, quoted: false };

/**
 * Strip prefixes (sudo, env, A=1, time, command, exec, nohup, nice, timeout, corepack, shell keywords, cmd's `if` and
 * `start`). `xargs` and `parallel` stay readable, but the arguments they add are unknown: a dynamic word stands for
 * them. Returns null when the command cannot be read.
 */
function stripPrefixes(words: Word[], dialect: Dialect): { words: Word[]; cwdChange?: string } | null {
  let w = words;
  let cwdChange: string | undefined;
  for (let guard = 0; guard < 12 && w.length; guard++) {
    const first = w[0];
    if (dialect !== 'cmd' && !first.quoted && /^[A-Za-z_][\w]*=/.test(first.text) && dialect === 'posix') {
      w = w.slice(1);
      continue;
    }
    if (
      !first.quoted &&
      !first.dynamic &&
      KEYWORDS.has(first.text.toLowerCase()) &&
      !(dialect === 'cmd' && (first.text.toLowerCase() === 'if' || first.text === '!'))
    ) {
      w = w.slice(1);
      continue;
    }
    const e = exeName(first);
    if (dialect === 'cmd' && e === 'if') {
      // if [/i] [not] exist X cmd · defined X cmd · errorlevel N cmd · a==b cmd · a EQU b cmd
      let i = 1;
      if (/^\/i$/i.test(w[i]?.text ?? '')) i++;
      if (/^not$/i.test(w[i]?.text ?? '')) i++;
      const k = (w[i]?.text ?? '').toLowerCase();
      if (['exist', 'defined', 'errorlevel', 'cmdextversion'].includes(k)) i += 2;
      else if (w[i + 1] && /^(==|equ|neq|lss|leq|gtr|geq)$/i.test(w[i + 1].text)) i += 3;
      else i += 1;
      w = w.slice(i);
      continue;
    }
    if (dialect === 'cmd' && e === 'start') {
      // start ["title"] [/d path] [/b /wait /min …] command
      let i = 1;
      if (w[i]?.quoted) i++;
      while (w[i] && /^\//.test(w[i].text)) {
        if (/^\/d$/i.test(w[i].text)) i++;
        i++;
      }
      w = w.slice(i);
      continue;
    }
    if (
      e === 'corepack' &&
      w[1] &&
      !w[1].dynamic &&
      /^(npm|pnpm|yarn|pnpx|npx|yarnpkg)(@[\w.+-]+)?$/i.test(w[1].text)
    ) {
      // corepack <binary name>[@<version>] [... args] (github.com/nodejs/corepack)
      w = [{ ...w[1], text: w[1].text.replace(/@.*$/, '') }, ...w.slice(2)];
      continue;
    }
    if (e === 'xargs' || e === 'parallel') {
      let i = 1;
      let repl: string | null = null;
      while (i < w.length && w[i].text.startsWith('-') && !w[i].quoted) {
        const t = w[i].text;
        if (t === '-I' || t === '--replace' || t === '-i') {
          repl = t === '-i' ? '{}' : (w[i + 1]?.text ?? '{}');
          i += t === '-i' ? 1 : 2;
          continue;
        }
        if (/^-I./.test(t)) {
          repl = t.slice(2);
          i++;
          continue;
        }
        if (/^--replace=/.test(t)) {
          repl = t.slice(10) || '{}';
          i++;
          continue;
        }
        if (XARGS_VALUED.has(t)) {
          i += 2;
          continue;
        }
        i++;
      }
      let rest = w.slice(i);
      const sep = rest.findIndex(x => x.text === ':::' || x.text === '::::');
      if (sep >= 0) rest = rest.slice(0, sep);
      if (!rest.length) return null;
      if (e === 'parallel' && !repl) repl = '{}';
      const swapped = repl
        ? rest.map(x => (x.text.includes(repl!) ? { ...x, text: x.text.split(repl!).join('$…'), dynamic: true } : x))
        : rest;
      w = repl && swapped.some(x => x.dynamic) ? swapped : [...swapped, DYN];
      continue;
    }
    if (e === 'sudo' || e === 'doas') {
      let i = 1;
      while (i < w.length && w[i].text.startsWith('-')) {
        if (/^-[ugCDhprtUT]$/.test(w[i].text)) i++;
        i++;
        if (w[i - 1].text === '--') break;
      }
      w = w.slice(i);
      continue;
    }
    if (e === 'env') {
      let i = 1;
      while (i < w.length) {
        const t = w[i].text;
        if (t === '-C' || t === '--chdir') {
          cwdChange = w[i + 1]?.text;
          i += 2;
          continue;
        }
        if (t === '-u' || t === '--unset') {
          i += 2;
          continue;
        }
        if (t === '-S' || t === '--split-string') return null;
        if (t.startsWith('-')) {
          i++;
          continue;
        }
        if (/^[A-Za-z_][\w]*=/.test(t)) {
          i++;
          continue;
        }
        break;
      }
      w = w.slice(i);
      continue;
    }
    if (e === 'command' || e === 'builtin' || e === 'nohup' || e === 'call') {
      w = w.slice(1);
      while (w[0] && /^-[pvV]$/.test(w[0].text) && e === 'command') w = w.slice(1);
      continue;
    }
    if (e === 'exec') {
      w = w.slice(1);
      while (w[0]?.text.startsWith('-')) w = w.slice(w[0].text === '-a' ? 2 : 1);
      continue;
    }
    if (e === 'time') {
      w = w.slice(1);
      while (w[0]?.text.startsWith('-')) w = w.slice(1);
      continue;
    }
    if (e === 'nice') {
      w = w.slice(1);
      if (w[0]?.text === '-n') w = w.slice(2);
      else if (/^-\d+$/.test(w[0]?.text ?? '')) w = w.slice(1);
      continue;
    }
    if (e === 'timeout') {
      w = w.slice(1);
      while (w[0]?.text.startsWith('-')) w = w.slice(/^-(s|k)$/.test(w[0].text) ? 2 : 1);
      w = w.slice(1);
      continue;
    }
    if (e === 'watch') return null;
    break;
  }
  return { words: w, cwdChange };
}

function command(ctx: Ctx, cmd: Cmd, cwd: string, dialect: Dialect, pushd: string[]): string {
  const stripped = stripPrefixes(cmd.words, dialect);
  guardCheck(ctx, stripped?.words ?? [], cmd, cwd, dialect);
  if (!stripped || !stripped.words.length) return cwd;
  const here = stripped.cwdChange ? joinPath(cwd, stripped.cwdChange) : cwd;
  const w = stripped.words;
  const e = exeName(w[0]);
  if (!e) return cwd;
  // directory changes persist for the rest of this (sub)shell
  if (
    e === 'cd' ||
    e === 'chdir' ||
    e === 'set-location' ||
    e === 'sl' ||
    e === 'pushd' ||
    e === 'push-location' ||
    e === 'popd' ||
    e === 'pop-location'
  ) {
    if (e === 'popd' || e === 'pop-location') return pushd.pop() ?? cwd;
    const args = w
      .slice(1)
      .filter(
        x =>
          !(x.text.startsWith('-') && !x.quoted && x.text.length > 1) && !(dialect === 'cmd' && /^\/d$/i.test(x.text)),
      );
    const target = args[0];
    if (!target || target.dynamic || target.text === '-') return cwd;
    if (e === 'pushd' || e === 'push-location') pushd.push(cwd);
    return joinPath(cwd, target.text);
  }
  dispatch(ctx, w, e, here, dialect, cmd);
  return cwd;
}

function dispatch(ctx: Ctx, w: Word[], e: string, cwd: string, dialect: Dialect, cmd: Cmd): void {
  const args = w.slice(1);
  // nested shells, one level (two with a script): bash -c "…", powershell -Command "…", cmd /c "…"
  // bash <(curl …), sh -c "$(curl …)", source <(curl …), python <(curl …): a script that comes from a download
  if ((SHELLS.has(e) || INTERPRETERS.has(e) || e === 'source' || e === '.') && cmd.subs.length) {
    const url = downloadIn(cmd.subs);
    if (url !== null) {
      ctx.actions.push({ kind: 'fetch_exec', ...(url ? { url, host: hostOf(url) ?? undefined } : {}) });
      return;
    }
  }
  if (SHELLS.has(e)) {
    const ci = args.findIndex(a => /^-[a-z]*c[a-z]*$/.test(a.text) && !a.quoted);
    if (ci >= 0 && args[ci + 1] && ctx.depth < MAX_DEPTH) {
      if (!args[ci + 1].dynamic) nest(ctx, args[ci + 1].text, 'posix', cwd);
      return;
    }
    // sh <<EOF … EOF and bash -s: the heredoc is the script
    if (!args.some(a => !a.text.startsWith('-')) && cmd.heredocs.length && ctx.depth < MAX_DEPTH)
      for (const h of cmd.heredocs) nest(ctx, h, 'posix', cwd);
    return;
  }
  if (PS_SHELLS.has(e)) {
    const ci = args.findIndex(a => /^[-/](c|command|commandwithargs)$/i.test(a.text));
    if (ci >= 0 && ctx.depth < MAX_DEPTH) {
      const rest = args
        .slice(ci + 1)
        .filter(x => !x.dynamic)
        .map(x => x.text)
        .join(' ');
      if (rest) nest(ctx, rest, 'powershell', cwd);
    }
    const ei = args.findIndex(a => /^[-/](e|ec|encodedcommand)$/i.test(a.text));
    if (ei >= 0 && args[ei + 1] && ctx.depth < MAX_DEPTH) {
      const dec = decodeUtf16Base64(args[ei + 1].text);
      if (dec) nest(ctx, dec, 'powershell', cwd);
    }
    return;
  }
  if (e === 'cmd') {
    const ci = args.findIndex(a => /^\/[ck]$/i.test(a.text));
    if (ci >= 0 && ctx.depth < MAX_DEPTH) {
      const rest = args
        .slice(ci + 1)
        .map(x => x.text)
        .join(' ');
      if (rest) nest(ctx, rest, 'cmd', cwd);
    }
    return;
  }
  // eval "npm i x", iex "npm i x", Invoke-Expression -Command "…": the literal is a command (same depth cap as bash -c)
  if (e === 'eval' || e === 'iex' || e === 'invoke-expression') {
    const text = args
      .filter(a => !(e !== 'eval' && /^-(c|command)$/i.test(a.text) && !a.quoted))
      .map(a => a.text)
      .join(' ');
    if (text && ctx.depth < MAX_DEPTH) nest(ctx, text, e === 'eval' ? 'posix' : 'powershell', cwd);
    return;
  }
  // Start-Process npm -ArgumentList 'install','x' (learn.microsoft.com …/start-process)
  if (e === 'start-process' || e === 'saps' || (e === 'start' && dialect === 'powershell'))
    return startProcess(ctx, args, cwd);
  // find … -exec|-execdir|-ok|-okdir cmd {} ; / +
  if (e === 'find') return findExec(ctx, args, cwd, dialect);
  if (e === 'git') return git(ctx, args, cwd);
  if (isOurCli(e, args))
    return ours(
      ctx,
      e === 'node'
        ? args.slice(1)
        : e === 'npx' || e === 'bunx'
          ? args.slice(args.findIndex(a => !a.text.startsWith('-')) + 1)
          : args,
      cwd,
    );
  if (e === 'yarnpkg') e = 'yarn';
  // runners that fetch and run a package, then (often) a CLI: npx wrangler deploy
  if (e === 'npx' || e === 'bunx' || e === 'uvx' || e === 'pnpx') {
    const eco: Ecosystem = e === 'uvx' ? 'pypi' : 'npm';
    const valued = new Set([
      '-p',
      '--package',
      '--from',
      '--with',
      '-w',
      '--with-requirements',
      '--with-editable',
      '--registry',
      '--python',
      '-c',
      '--call',
      '--index',
      '--index-url',
      '--default-index',
    ]);
    const { flags, pos } = parseFlags(args, valued);
    const pkgWords: Word[] = [];
    for (const k of ['-p', '--package', '--from']) for (const v of flagValues(args, k)) pkgWords.push(v);
    if (eco === 'pypi')
      for (const k of ['--with', '-w']) for (const v of flagValues(args, k)) pkgWords.push(...splitWith(v));
    const firstIdx = args.findIndex(a => a === pos[0]);
    const runPkg = pos[0];
    if (
      runPkg &&
      !flagValues(args, '-p').length &&
      !flagValues(args, '--package').length &&
      !flagValues(args, '--from').length
    )
      pkgWords.push(runPkg);
    const { specs, unreadable } = specsOf(pkgWords, eco);
    const reg = flags.get('--registry') ?? flags.get('--index-url') ?? flags.get('--default-index');
    if (specs.length || unreadable)
      ctx.actions.push({
        kind: 'run_remote',
        manager: e,
        ecosystem: eco,
        packages: specs,
        cwd,
        ...(typeof reg === 'string' ? { registry: reg } : {}),
        ...(unreadable ? { unreadable } : {}),
      });
    if (eco === 'pypi') withRequirements(ctx, args, cwd, e);
    if (runPkg && firstIdx >= 0) {
      // the binary named after the package runs with the rest of the words
      afterRunner(ctx, [{ ...runPkg, text: bareBin(runPkg.text) }, ...args.slice(firstIdx + 1)], cwd);
    }
    return;
  }
  if (e === 'pipx') {
    const sub = args[0]?.text;
    const valued = new Set([
      '--python',
      '--spec',
      '--index-url',
      '--pip-args',
      '--suffix',
      '--with',
      '--python-args',
      '--fetch-python',
      '--cooldown',
      '--backend',
    ]);
    const { pos } = parseFlags(args.slice(1), valued);
    if (sub === 'run') {
      // pipx run --spec <spec> <app> (pipx.pypa.io/stable/reference/cli.html)
      const spec = flagValues(args.slice(1), '--spec');
      const words = [...(spec.length ? spec : pos.slice(0, 1)), ...flagValues(args.slice(1), '--with')];
      const { specs, unreadable } = specsOf(words, 'pypi');
      if (specs.length || unreadable)
        ctx.actions.push({
          kind: 'run_remote',
          manager: 'pipx',
          ecosystem: 'pypi',
          packages: specs,
          cwd,
          ...(unreadable ? { unreadable } : {}),
        });
    }
    if ((sub === 'install' || sub === 'inject') && pos.length) {
      const { specs, unreadable } = specsOf(sub === 'inject' ? pos.slice(1) : pos, 'pypi');
      if (specs.length || unreadable)
        ctx.actions.push({
          kind: 'install',
          manager: 'pipx',
          ecosystem: 'pypi',
          packages: specs,
          manifest: false,
          cwd,
          global: true,
          ...(unreadable ? { unreadable } : {}),
        });
    }
    return;
  }
  if (e === 'npm' || e === 'pnpm' || e === 'yarn' || e === 'bun' || e === 'deno') {
    if (jsManager(ctx, e, args, cwd, cmd)) return;
  }
  if (e === 'pip' || e === 'pip3' || /^pip3\.\d+$/.test(e)) return pip(ctx, e, args, cwd);
  if (/^(python|python3|py|python3\.\d+)$/.test(e)) {
    const mi = args.findIndex(a => a.text === '-m');
    if (mi >= 0) {
      const mod = args[mi + 1]?.text;
      if (mod === 'pip') return pip(ctx, 'pip', args.slice(mi + 2), cwd);
      if (mod === 'uv') {
        uv(ctx, args.slice(mi + 2), cwd);
        return;
      }
      if (mod === 'poetry') {
        poetryPdm(ctx, 'poetry', args.slice(mi + 2), cwd);
        return;
      }
      if (mod === 'twine') return ship(ctx, 'twine', args.slice(mi + 2), cwd);
      if (mod === 'pipx')
        return dispatch(
          ctx,
          [{ text: 'pipx', dynamic: false, quoted: false }, ...args.slice(mi + 2)],
          'pipx',
          cwd,
          dialect,
          cmd,
        );
    }
    return;
  }
  if (e === 'uv') {
    if (uv(ctx, args, cwd)) return;
  }
  if (e === 'poetry' || e === 'pdm') {
    if (poetryPdm(ctx, e, args, cwd)) return;
  }
  ship(ctx, e, args, cwd);
}

const UV_RUN_VALUED = new Set([
  '--with',
  '-w',
  '--with-requirements',
  '--with-editable',
  '--python',
  '-p',
  '--package',
  '--env-file',
  '--index',
  '--default-index',
  '--index-url',
  '--extra-index-url',
  '--directory',
  '--project',
  '--group',
  '--extra',
  '--only-group',
  '--no-group',
]);

/** Classify a list of words as one simple command (the command part of find -exec, uv run, Start-Process). */
function dispatchWords(ctx: Ctx, words: Word[], cwd: string, dialect: Dialect = 'posix'): void {
  if (!words.length) return;
  command(ctx, { t: 'cmd', words, heredocs: [], subs: [], redirects: [], writes: [] }, cwd, dialect, []);
}

/**
 * Start-Process [-FilePath] <file> [[-ArgumentList] <string[]>] [-WorkingDirectory <dir>] …: aliases -PSPath/-Path and
 * -Args; command aliases saps and start. An argument list is one string or several separated by commas.
 */
function startProcess(ctx: Ctx, args: Word[], cwd: string): void {
  let file: Word | null = null;
  let list: Word | null = null;
  let here = cwd;
  const positional: Word[] = [];
  for (let i = 0; i < args.length; i++) {
    const t = args[i].text.toLowerCase();
    if (args[i].quoted || !t.startsWith('-') || t.length < 2) {
      positional.push(args[i]);
      continue;
    }
    const name = t.replace(/:$/, '');
    if (/^-(f|fi|fil|file|filep|filepa|filepat|filepath|path|pspath)$/.test(name)) {
      file = args[i + 1] ?? null;
      i++;
      continue;
    }
    if (
      /^-(a|ar|arg|args|argu|argum|argume|argumen|argument|argumentl|argumentli|argumentlis|argumentlist)$/.test(name)
    ) {
      list = args[i + 1] ?? null;
      i++;
      continue;
    }
    if (/^-wo/.test(name)) {
      const d = args[i + 1];
      if (d && !d.dynamic) here = joinPath(cwd, d.text);
      i++;
      continue;
    }
    if (
      /^-(v|verb|win|windowstyle|r|red|redirect|c|cr|credential|e|env|environment)/.test(name) &&
      !/^-(nonewwindow|wait|passthru|loaduserprofile|usenewenvironment)$/.test(name)
    ) {
      i++;
      continue;
    }
  }
  if (!file && positional.length) file = positional.shift()!;
  if (!list && positional.length) list = positional.shift()!;
  if (!file || file.dynamic) return;
  const argText = list ? list.text.replace(/,/g, ' ') : '';
  const exe = /\s/.test(file.text) ? `'${file.text.replace(/'/g, "''")}'` : file.text;
  if (ctx.depth < MAX_DEPTH) nest(ctx, `& ${exe} ${argText}`.trim(), 'powershell', here);
}

/** find … -exec|-execdir|-ok|-okdir <command> {} ; (or +): the command runs once per file; {} is a file name. */
function findExec(ctx: Ctx, args: Word[], cwd: string, dialect: Dialect): void {
  for (let i = 0; i < args.length; i++) {
    if (!/^-(exec|execdir|ok|okdir)$/.test(args[i].text)) continue;
    let j = i + 1;
    const words: Word[] = [];
    while (j < args.length && args[j].text !== ';' && !(args[j].text === '+' && args[j - 1]?.text === '{}')) {
      words.push(
        args[j].text.includes('{}')
          ? { ...args[j], text: args[j].text.split('{}').join('$…'), dynamic: true }
          : args[j],
      );
      j++;
    }
    if (ctx.depth < MAX_DEPTH) {
      ctx.depth++;
      try {
        dispatchWords(ctx, words, cwd, dialect);
      } finally {
        ctx.depth--;
      }
    }
    i = j;
  }
}

// ---------- weakening through the shell ----------

const lowerSet = (l: string[]) => new Set(l.map(x => x.toLowerCase()));
const REMOVERS = lowerSet(WD.removers),
  MOVERS = lowerSet(WD.movers),
  COPIERS = lowerSet(WD.copiers),
  WRITERS = lowerSet(WD.writers);
const PROFILES = lowerSet(WD.profiles);

function fwdLower(p: string): string {
  return p
    .replace(/\\/g, '/')
    .replace(/\/{2,}/g, '/')
    .replace(/\/+$/, '')
    .toLowerCase();
}

/** A path that names a file holding our entries, a folder holding one, or our data and config folders. */
function isGuardedPath(p: string, guarded: string[] | undefined): boolean {
  const f = fwdLower(p.replace(/^["']|["']$/g, ''));
  if (!f) return false;
  if (guardedKind(f)) return true;
  if ([...WD.settingsDirs, ...WD.gitHookDirs].some(d => f === d || f.endsWith('/' + d))) return true;
  if (/(^|\/)security-preflight(\/|$)/.test(f)) return true;
  for (const g of guarded ?? []) {
    const gg = fwdLower(g);
    if (gg && (f === gg || f.startsWith(gg + '/') || gg.startsWith(f + '/'))) return true;
  }
  return false;
}

function inPlace(e: string, words: Word[]): boolean {
  const flags = WD.inPlaceEditors[e];
  if (!flags) return false;
  return words
    .slice(1)
    .some(
      w =>
        !w.quoted &&
        (flags.includes(w.text) ||
          (e === 'sed' && /^-i\S*$/.test(w.text)) ||
          (e === 'sed' && w.text.startsWith('--in-place')) ||
          (e === 'perl' && /^-\w*i/.test(w.text))),
    );
}

/** rm / mv / sed -i / tee / > … naming a harness settings file, a git hook, or our data or config folder. */
function guardCheck(ctx: Ctx, w: Word[], cmd: Cmd, cwd: string, dialect: Dialect): void {
  const paths: string[] = [...cmd.writes];
  const e = exeName(w[0]);
  if (e) {
    const pos = w
      .slice(1)
      .filter(
        a =>
          !(a.text.startsWith('-') && !a.quoted && a.text.length > 1) && !(dialect === 'cmd' && /^\/\w+$/.test(a.text)),
      );
    if (REMOVERS.has(e) || MOVERS.has(e) || WRITERS.has(e) || inPlace(e, w)) paths.push(...pos.map(a => a.text));
    else if (COPIERS.has(e) && pos.length >= 2) paths.push(pos[pos.length - 1].text);
  }
  const hits = [...new Set(paths.filter(p => isGuardedPath(p, ctx.env.guarded)))];
  if (hits.length) ctx.actions.push({ kind: 'weaken', what: 'settings_change', paths: hits.slice(0, 10), cwd });
}

/** setx / [Environment]::SetEnvironmentVariable(…, 'User') / launchctl setenv / a write into a shell profile, with one of our variables. */
function persistCheck(ctx: Ctx, cmds: Cmd[], cwd: string): void {
  const texts: string[] = [];
  for (const c of cmds) {
    for (const w of c.words) texts.push(w.text);
    texts.push(...c.redirects, ...c.heredocs);
  }
  const all = texts.join(' ');
  const vars = [...new Set((all.match(ENV_VAR_RE_G) ?? []).map(v => v.toUpperCase()))];
  if (!vars.length) return;
  let how: string | null = null;
  for (const c of cmds) {
    const words = stripPrefixes(c.words, 'posix')?.words ?? c.words;
    const e = exeName(words[0]);
    const lw = words.map(x => x.text.toLowerCase());
    const isProfile = (p: string) =>
      PROFILES.has(baseName(p.replace(/\\/g, '/')).toLowerCase()) ||
      WD.profileVariables.some(v => p.toLowerCase().startsWith(v));
    if (e && WD.persist.programs.includes(e)) how = e;
    else if (e === 'launchctl' && lw[1] === WD.persist.launchctl) how = `launchctl ${WD.persist.launchctl}`;
    else if (
      lw.some(t => t.includes(WD.persist.dotnetMethod.toLowerCase())) &&
      WD.persist.dotnetPersistentTargets.some(t => new RegExp(`\\b${t}\\b`, 'i').test(all))
    )
      how = `[Environment]::${WD.persist.dotnetMethod}`;
    else {
      const writesTo = [
        ...c.writes,
        ...(e && (WRITERS.has(e) || inPlace(e, words)) ? words.slice(1).map(x => x.text) : []),
      ];
      const prof = writesTo.find(isProfile);
      if (prof) how = `a write to ${baseName(prof.replace(/\\/g, '/'))}`;
    }
    if (how) break;
  }
  if (how) ctx.actions.push({ kind: 'weaken', what: 'env_persist', vars: vars.slice(0, 5), reason: how, cwd });
}

function bareBin(pkg: string): string {
  // npx create-vite@5 → create-vite; npx @scope/cli → cli
  const s = npmSpec(pkg);
  const name = s?.name ?? pkg;
  return name.startsWith('@') ? (name.split('/')[1] ?? name) : name;
}

function decodeUtf16Base64(b: string): string | null {
  try {
    const bin = atob(b);
    let out = '';
    for (let i = 0; i + 1 < bin.length; i += 2)
      out += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
    return out;
  } catch {
    return null;
  }
}

function nest(ctx: Ctx, text: string, dialect: Dialect, cwd: string): void {
  ctx.depth++;
  try {
    run(ctx, text, dialect, cwd);
  } finally {
    ctx.depth--;
  }
}

// ---------- JavaScript package managers ----------

const NPM_VALUED = new Set([
  '--registry',
  '--prefix',
  '-w',
  '--workspace',
  '--tag',
  '--omit',
  '--include',
  '--cache',
  '--userconfig',
  '--save-prefix',
  '--install-strategy',
  '--before',
  '--loglevel',
  '-C',
  '--dir',
  '--filter',
  '-F',
  '--cwd',
  '--network-timeout',
  '--mutex',
  '--modules-folder',
  '--config',
  '--reporter',
  '--store-dir',
  '--virtual-store-dir',
  '--lockfile-dir',
  '--backend',
  '--cache-dir',
  '--package',
  '-p',
  '--call',
  '-c',
  '--node-options',
  '--location',
  '--access',
  '--otp',
  '--allow-scripts',
  '--allow-net',
  '--allow-read',
  '--allow-write',
  '--allow-env',
  '--import-map',
  '--lock',
  '--name',
  '-n',
  '--root',
  '--mode',
]);
const NPM_INSTALL = new Set([
  'install',
  'i',
  'in',
  'ins',
  'inst',
  'insta',
  'instal',
  'isnt',
  'isntal',
  'isntall',
  'add',
  'install-test',
  'it',
  'install-clean-test',
  'install-ci-test',
  'ci',
  'clean-install',
  'ic',
  'update',
  'up',
  'upgrade',
  'udpate',
]);
const YARN_CMDS = new Set([
  'install',
  'add',
  'remove',
  'up',
  'upgrade',
  'run',
  'dlx',
  'create',
  'exec',
  'npm',
  'workspace',
  'workspaces',
  'why',
  'info',
  'init',
  'set',
  'config',
  'cache',
  'global',
  'link',
  'unlink',
  'pack',
  'publish',
  'version',
  'plugin',
  'node',
  'bin',
  'audit',
  'outdated',
  'list',
  'test',
  'login',
  'logout',
  'owner',
  'tag',
  'team',
  'import',
  'patch',
  'dedupe',
  'explain',
  'constraints',
  'rebuild',
  'stage',
  'unplug',
  'search',
  'licenses',
  'generate-lock-entry',
  'check',
  'autoclean',
  'policies',
]);
const PNPM_CMDS = new Set([
  'install',
  'i',
  'add',
  'remove',
  'rm',
  'uninstall',
  'update',
  'up',
  'upgrade',
  'run',
  'dlx',
  'create',
  'exec',
  'test',
  't',
  'publish',
  'pack',
  'link',
  'unlink',
  'list',
  'ls',
  'why',
  'outdated',
  'audit',
  'store',
  'env',
  'setup',
  'init',
  'import',
  'rebuild',
  'prune',
  'fetch',
  'install-test',
  'it',
  'patch',
  'patch-commit',
  'deploy',
  'licenses',
  'config',
  'root',
  'bin',
  'start',
  'server',
  'recursive',
  '-r',
  'ci',
  'dedupe',
  'self-update',
  'approve-builds',
  'cat-file',
  'cat-index',
  'find-hash',
  'docs',
  'home',
  'view',
  'info',
  'show',
  'login',
  'logout',
  'whoami',
  'owner',
  'search',
  'version',
  'stop',
  'restart',
]);
const BUN_CMDS = new Set([
  'install',
  'i',
  'add',
  'a',
  'remove',
  'rm',
  'update',
  'run',
  'x',
  'create',
  'c',
  'test',
  'build',
  'publish',
  'pm',
  'link',
  'unlink',
  'init',
  'upgrade',
  'outdated',
  'patch',
  'audit',
  'info',
  'why',
  'repl',
  'exec',
]);

/** Package specs of the words; `unreadable` when a name comes from a variable, a substitution or another program. */
function specsOf(words: Word[], eco: Ecosystem): { specs: Spec[]; unreadable: boolean } {
  const specs: Spec[] = [];
  let unreadable = false;
  for (const p of words) {
    // npm i $PKG: nothing to judge, but never silent. A word that is "dynamic" only through glob characters
    // (pip install requests[socks], -e .[dev]) reaches the program as typed when nothing matches it.
    if (p.dynamic && /[$\x60%…]/.test(p.text)) {
      unreadable = true;
      continue;
    }
    let t = p.text;
    if (eco === 'npm' && /^(npm|jsr):/.test(t)) {
      if (t.startsWith('jsr:')) continue;
      t = t.slice(4);
    }
    const s = eco === 'npm' ? npmSpec(t) : pypiSpec(t);
    if (s) specs.push(s);
  }
  return { specs, unreadable };
}

/** Every value of a repeatable flag (`--with a --with b`, `--with=a`); a dynamic value stays dynamic. */
function flagValues(words: Word[], flag: string): Word[] {
  const out: Word[] = [];
  for (let k = 0; k < words.length; k++) {
    const t = words[k].text;
    if (words[k].quoted && !words[k].dynamic) continue;
    if (t === flag && words[k + 1]) {
      out.push(words[k + 1]);
      k++;
      continue;
    }
    if (t.startsWith(flag + '=')) out.push({ ...words[k], text: t.slice(flag.length + 1) });
  }
  return out;
}

/** `--with a,b`: split on commas only when every part starts like a package name (a range such as `x>=1,<2` stays whole). */
function splitWith(w: Word): Word[] {
  if (w.dynamic || !w.text.includes(',')) return [w];
  const parts = w.text
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  return parts.every(p => /^[A-Za-z0-9]/.test(p)) ? parts.map(p => ({ ...w, text: p })) : [w];
}

/** uv run / uvx `--with-requirements <file>`: the packages listed in those files, as a manifest install. */
function withRequirements(ctx: Ctx, args: Word[], cwd: string, manager: string): void {
  const files = flagValues(args, '--with-requirements');
  if (!files.length) return;
  const readable = files.filter(f => !f.dynamic).map(f => f.text);
  ctx.actions.push({
    kind: 'install',
    manager,
    ecosystem: 'pypi',
    packages: [],
    manifest: readable.length > 0,
    cwd,
    ...(readable.length ? { files: readable } : {}),
    ...(readable.length < files.length ? { unreadable: true } : {}),
  });
}

/** After a runner (npx, pnpm dlx, yarn dlx, bun x, npm exec): our own CLI, or a ship command. */
function afterRunner(ctx: Ctx, binWords: Word[], cwd: string): void {
  const be = exeName(binWords[0]);
  if (!be) return;
  if (be === PRODUCT.cliName || be === PRODUCT.shortCliName) return ours(ctx, binWords.slice(1), cwd);
  ship(ctx, be, binWords.slice(1), cwd);
}

/** npm, pnpm, yarn 1 and bun: --ignore-scripts; yarn 2+: --mode=skip-build. */
function stopsScripts(words: Word[]): boolean {
  return words.some(
    (w, k) =>
      !w.quoted &&
      (w.text === '--ignore-scripts' ||
        w.text === '--ignore-scripts=true' ||
        w.text === '--mode=skip-build' ||
        (w.text === '--mode' && words[k + 1]?.text === 'skip-build')),
  );
}

/** Returns true when the command was handled as a package manager command. */
function jsManager(ctx: Ctx, mgr: string, args: Word[], cwd: string, cmd: Cmd): boolean {
  // global flags before the subcommand: pnpm -C dir add x, yarn --cwd dir add x, npm --prefix dir i
  let i = 0;
  let here = cwd;
  while (i < args.length && args[i].text.startsWith('-')) {
    const t = args[i].text;
    if (['-C', '--dir', '--prefix', '--cwd'].includes(t) && args[i + 1]) {
      if (!args[i + 1].dynamic) here = joinPath(cwd, args[i + 1].text);
      i += 2;
      continue;
    }
    if (NPM_VALUED.has(t)) {
      i += 2;
      continue;
    }
    i++;
  }
  const subW = args[i];
  const sub = subW?.dynamic ? null : (subW?.text ?? '');
  const rest = args.slice(i + 1);
  const { flags, pos, afterDashDash } = parseFlags(rest, NPM_VALUED);
  for (const k of ['--prefix', '-C', '--dir', '--cwd']) {
    const v = flags.get(k);
    if (typeof v === 'string' && v !== '$') here = joinPath(cwd, v);
  }
  const registry = typeof flags.get('--registry') === 'string' ? (flags.get('--registry') as string) : undefined;
  const global =
    flags.has('-g') || flags.has('--global') || (flags.has('--location') && flags.get('--location') === 'global');
  const noScripts = stopsScripts(args);
  const install = (pkgs: Word[], manifestInstall: boolean, m = mgr) => {
    const { specs, unreadable } = specsOf(pkgs, 'npm');
    if (!manifestInstall && !specs.length && !unreadable) return;
    ctx.actions.push({
      kind: 'install',
      manager: m,
      ecosystem: 'npm',
      packages: specs,
      manifest: manifestInstall,
      cwd: here,
      ...(registry ? { registry } : {}),
      ...(global ? { global } : {}),
      ...(unreadable ? { unreadable } : {}),
      ...(noScripts ? { ignoreScripts: true } : {}),
    });
  };
  const remote = (pkg: Word | undefined, m: string, createStyle = false) => {
    if (!pkg) return;
    if (pkg.dynamic) {
      ctx.actions.push({ kind: 'run_remote', manager: m, ecosystem: 'npm', packages: [], cwd: here, unreadable: true });
      return;
    }
    let name = pkg.text;
    if (createStyle) name = createPackage(name);
    const s = npmSpec(name);
    if (s)
      ctx.actions.push({
        kind: 'run_remote',
        manager: m,
        ecosystem: 'npm',
        packages: [s],
        cwd: here,
        ...(registry ? { registry } : {}),
      });
  };
  if (sub === null) return true;
  if (mgr === 'deno') {
    if (sub === 'install' || sub === 'add' || sub === 'i') {
      const npmPkgs = pos.filter(p => /^npm:/.test(p.text));
      if (npmPkgs.length) install(npmPkgs, false, 'deno');
      else if (!pos.length && sub !== 'add') install([], true, 'deno');
      return true;
    }
    if (sub === 'run' || sub === 'x') {
      const t = pos[0];
      if (t && /^npm:/.test(t.text)) remote({ ...t, text: t.text.slice(4) }, 'deno');
      return true;
    }
    return true;
  }
  if (mgr === 'npm') {
    if (NPM_INSTALL.has(sub)) {
      install(pos, pos.length === 0);
      return true;
    }
    if (sub === 'exec' || sub === 'x') {
      const p = flags.get('--package') ?? flags.get('-p');
      if (typeof p === 'string') remote({ text: p, dynamic: p === '$', quoted: false }, 'npm exec');
      else remote(pos[0], 'npm exec');
      const binWords =
        typeof p === 'string'
          ? pos.concat(afterDashDash)
          : pos
              .slice(0, 1)
              .map(x => ({ ...x, text: bareBin(x.text) }))
              .concat(pos.slice(1), afterDashDash);
      afterRunner(ctx, binWords, here);
      return true;
    }
    if (sub === 'init' || sub === 'create' || sub === 'innit') {
      if (pos[0]) remote(pos[0], 'npm init', true);
      return true;
    }
    if (sub === 'run' || sub === 'run-script' || sub === 'rum' || sub === 'urn') {
      runScript(ctx, pos[0], afterDashDash, here, mgr);
      return true;
    }
    if (['test', 't', 'tst', 'start', 'stop', 'restart'].includes(sub)) {
      runScript(
        ctx,
        { text: { t: 'test', tst: 'test' }[sub as 't'] ?? sub, dynamic: false, quoted: false },
        afterDashDash,
        here,
        mgr,
      );
      return true;
    }
    if (sub === 'publish') {
      ship(ctx, 'npm', [subW, ...rest], here);
      return true;
    }
    return true;
  }
  if (mgr === 'pnpm') {
    if (sub === 'add' || ((sub === 'install' || sub === 'i') && pos.length)) {
      install(pos, false);
      return true;
    }
    if (
      sub === 'install' ||
      sub === 'i' ||
      sub === 'ci' ||
      sub === 'update' ||
      sub === 'up' ||
      sub === 'upgrade' ||
      sub === 'install-test' ||
      sub === 'it'
    ) {
      install(pos, pos.length === 0);
      return true;
    }
    if (sub === 'dlx') {
      remote(pos[0], 'pnpm dlx');
      if (pos[0]) afterRunner(ctx, [{ ...pos[0], text: bareBin(pos[0].text) }, ...pos.slice(1)], here);
      return true;
    }
    if (sub === 'create') {
      remote(pos[0], 'pnpm create', true);
      return true;
    }
    if (sub === 'exec') {
      if (pos[0]) afterRunner(ctx, [pos[0], ...pos.slice(1), ...afterDashDash], here);
      return true;
    }
    if (sub === 'run' || sub === 'run-script') {
      runScript(ctx, pos[0], afterDashDash.length ? afterDashDash : pos.slice(1), here, mgr);
      return true;
    }
    if (sub === 'test' || sub === 't' || sub === 'start') {
      runScript(ctx, { text: sub === 't' ? 'test' : sub, dynamic: false, quoted: false }, afterDashDash, here, mgr);
      return true;
    }
    if (sub === 'publish') {
      ship(ctx, 'pnpm', [subW, ...rest], here);
      return true;
    }
    if (!PNPM_CMDS.has(sub)) {
      scriptOrBin(ctx, subW, rest, here, mgr);
      return true;
    }
    return true;
  }
  if (mgr === 'yarn') {
    if (sub === '') {
      install([], true);
      return true;
    }
    if (sub === 'add') {
      install(pos, false);
      return true;
    }
    if (sub === 'install' || sub === 'up' || sub === 'upgrade') {
      install([], true);
      return true;
    }
    // yarn workspace <workspaceName> <commandName> ... (yarnpkg.com/cli/workspace)
    if (sub === 'workspace' && rest.length > 1 && !rest[0].dynamic)
      return jsManager(ctx, 'yarn', rest.slice(1), here, cmd);
    if (sub === 'global' && rest[0]?.text === 'add') {
      install(parseFlags(rest.slice(1), NPM_VALUED).pos, false);
      return true;
    }
    if (sub === 'dlx') {
      remote(pos[0], 'yarn dlx');
      if (pos[0]) afterRunner(ctx, [{ ...pos[0], text: bareBin(pos[0].text) }, ...pos.slice(1)], here);
      return true;
    }
    if (sub === 'create') {
      remote(pos[0], 'yarn create', true);
      return true;
    }
    if (sub === 'run') {
      runScript(ctx, pos[0], pos.slice(1).concat(afterDashDash), here, mgr);
      return true;
    }
    if (sub === 'test') {
      runScript(ctx, { text: 'test', dynamic: false, quoted: false }, afterDashDash, here, mgr);
      return true;
    }
    if (sub === 'npm' && rest[0]?.text === 'publish') {
      ship(ctx, 'yarn', [subW, ...rest], here);
      return true;
    }
    if (!YARN_CMDS.has(sub)) {
      scriptOrBin(ctx, subW, rest, here, mgr);
      return true;
    }
    return true;
  }
  if (mgr === 'bun') {
    if (sub === 'add' || sub === 'a' || ((sub === 'install' || sub === 'i') && pos.length)) {
      install(pos, false);
      return true;
    }
    if (sub === 'install' || sub === 'i' || sub === 'update') {
      install([], true);
      return true;
    }
    if (sub === 'x') {
      remote(pos[0], 'bun x');
      if (pos[0]) afterRunner(ctx, [{ ...pos[0], text: bareBin(pos[0].text) }, ...pos.slice(1)], here);
      return true;
    }
    if (sub === 'create' || sub === 'c') {
      remote(pos[0], 'bun create', true);
      return true;
    }
    if (sub === 'run') {
      runScript(ctx, pos[0], pos.slice(1).concat(afterDashDash), here, mgr);
      return true;
    }
    if (sub === 'publish') {
      ship(ctx, 'bun', [subW, ...rest], here);
      return true;
    }
    if (!BUN_CMDS.has(sub) && !/\.[cm]?[jt]sx?$/.test(sub)) {
      scriptOrBin(ctx, subW, rest, here, mgr);
      return true;
    }
    return true;
  }
  void cmd;
  return false;
}

/** npm init <x> → create-<x>; @scope → @scope/create; @scope/x → @scope/create-x (npm init docs). */
function createPackage(name: string): string {
  if (/^@[a-z0-9][\w.~-]*$/i.test(name)) return name + '/create';
  const s = npmSpec(name);
  if (!s || !s.name) return name;
  const ver = s.version ?? s.range;
  const suffix = ver ? '@' + ver : '';
  if (s.name.startsWith('@')) {
    const [scope, n] = s.name.split('/');
    return (n ? `${scope}/create-${n}` : `${scope}/create`) + suffix;
  }
  return (s.name.startsWith('create-') ? s.name : `create-${s.name}`) + suffix;
}

function readScripts(ctx: Ctx, cwd: string): Record<string, string> | null {
  const t = ctx.env.readFile?.(joinPath(cwd, 'package.json'));
  if (!t) return null;
  try {
    const j = JSON.parse(t.replace(/^\uFEFF/, ''));
    return j && typeof j.scripts === 'object' && j.scripts ? j.scripts : null;
  } catch {
    return null;
  }
}

/** npm run x: classify the script and its pre/post scripts, one level, with extra arguments appended. */
function runScript(ctx: Ctx, name: Word | undefined, extra: Word[], cwd: string, mgr: string): void {
  if (!name || name.dynamic || ctx.scriptDepth >= 1) return;
  const scripts = readScripts(ctx, cwd);
  if (!scripts) return;
  const tail = extra
    .filter(x => !x.dynamic)
    .map(x => quoteArg(x.text))
    .join(' ');
  ctx.scriptDepth++;
  try {
    for (const key of ['pre' + name.text, name.text, 'post' + name.text]) {
      const body = scripts[key];
      if (typeof body !== 'string' || body.length > 64 * 1024) continue;
      run(ctx, key === name.text && tail ? body + ' ' + tail : body, 'posix', cwd);
    }
  } finally {
    ctx.scriptDepth--;
  }
  void mgr;
}

function quoteArg(t: string): string {
  return /^[\w@%+=:,./-]+$/.test(t) ? t : `'${t.replace(/'/g, `'\\''`)}'`;
}

/** pnpm <x> / yarn <x> / bun <x>: a script when package.json has it, else a binary from node_modules/.bin. */
function scriptOrBin(ctx: Ctx, w: Word, rest: Word[], cwd: string, mgr: string): void {
  const scripts = readScripts(ctx, cwd);
  if (scripts && typeof scripts[w.text] === 'string') return runScript(ctx, w, rest, cwd, mgr);
  const be = exeName(w);
  if (be) ship(ctx, be, rest, cwd);
}

// ---------- Python ----------

const PIP_VALUED = new Set([
  '-r',
  '--requirement',
  '-c',
  '--constraint',
  '-e',
  '--editable',
  '-i',
  '--index-url',
  '--extra-index-url',
  '-f',
  '--find-links',
  '--trusted-host',
  '-t',
  '--target',
  '--prefix',
  '--root',
  '--python',
  '-p',
  '--platform',
  '--python-version',
  '--implementation',
  '--abi',
  '--only-binary',
  '--no-binary',
  '--progress-bar',
  '--src',
  '--upgrade-strategy',
  '--log',
  '--proxy',
  '--retries',
  '--timeout',
  '--exists-action',
  '--cert',
  '--client-cert',
  '--cache-dir',
  '--report',
  '--index',
  '--default-index',
  '--group',
  '--extra',
  '--with',
  '--from',
  '--source',
  '-s',
  '--optional',
  '--dev-group',
  '-G',
  '--directory',
  '--project',
]);

function pip(ctx: Ctx, mgr: string, args: Word[], cwd: string): void {
  const sub = args[0]?.text;
  if (sub !== 'install' && sub !== 'download') return;
  const all = args.slice(1);
  const { flags, pos } = parseFlags(all, PIP_VALUED);
  const files: string[] = [];
  let unreadableFile = false;
  for (let i = 0; i < all.length; i++) {
    const t = all[i].text;
    if ((t === '-r' || t === '--requirement') && all[i + 1]?.dynamic) unreadableFile = true;
    if ((t === '-r' || t === '--requirement') && all[i + 1] && !all[i + 1].dynamic) files.push(all[i + 1].text);
    else if (/^--requirement=/.test(t)) files.push(t.slice(14));
    else if (/^-r\S/.test(t)) files.push(t.slice(2));
  }
  const index = flags.get('-i') ?? flags.get('--index-url');
  const extra: string[] = [];
  for (let i = 0; i < all.length; i++)
    if (all[i].text === '--extra-index-url' && all[i + 1]) extra.push(all[i + 1].text);
    else if (all[i].text.startsWith('--extra-index-url=')) extra.push(all[i].text.slice(18));
  // pip install -e . / -e git+…: an editable install from a path or a repository (reported, not judged)
  const editable = [...flagValues(all, '-e'), ...flagValues(all, '--editable')];
  const { specs, unreadable } = specsOf([...editable, ...pos], 'pypi');
  if (!specs.length && !files.length && !unreadable && !unreadableFile) return;
  const named = specs.some(x => x.source === 'registry');
  ctx.actions.push({
    kind: 'install',
    manager: mgr,
    ecosystem: 'pypi',
    packages: specs,
    manifest: files.length > 0 && !named && !unreadable,
    cwd,
    ...(unreadable || unreadableFile ? { unreadable: true } : {}),
    ...(typeof index === 'string' && !/pypi\.org\/simple/i.test(index) ? { registry: index } : {}),
    ...(extra.length ? { extraIndex: extra } : {}),
    ...(files.length ? { files } : {}),
  });
}

function uv(ctx: Ctx, args: Word[], cwd: string): boolean {
  const sub = args[0]?.text;
  if (sub === 'pip') {
    pip(ctx, 'uv pip', args.slice(1), cwd);
    return true;
  }
  const { flags, pos } = parseFlags(args.slice(1), PIP_VALUED);
  const index = flags.get('--index') ?? flags.get('--default-index') ?? flags.get('--index-url');
  const reg = typeof index === 'string' && !/pypi\.org\/simple/i.test(index) ? { registry: index } : {};
  if (sub === 'add') {
    const { specs, unreadable } = specsOf(pos, 'pypi');
    if (specs.length || unreadable)
      ctx.actions.push({
        kind: 'install',
        manager: 'uv',
        ecosystem: 'pypi',
        packages: specs,
        manifest: false,
        cwd,
        ...reg,
        ...(unreadable ? { unreadable } : {}),
      });
    return true;
  }
  if (sub === 'run') {
    // uv run --with <pkg> [--with-requirements <file>] <command> (docs.astral.sh/uv/reference/cli/#uv-run)
    const rargs = args.slice(1);
    const withs = [...flagValues(rargs, '--with'), ...flagValues(rargs, '-w')].flatMap(splitWith);
    const r = specsOf(withs, 'pypi');
    if (r.specs.length || r.unreadable)
      ctx.actions.push({
        kind: 'run_remote',
        manager: 'uv run',
        ecosystem: 'pypi',
        packages: r.specs,
        cwd,
        ...(r.unreadable ? { unreadable: true } : {}),
      });
    withRequirements(ctx, rargs, cwd, 'uv run');
    // the command after the options runs in that environment
    let k = 0;
    while (k < rargs.length && rargs[k].text.startsWith('-') && !rargs[k].quoted) {
      if (rargs[k].text === '--') {
        k++;
        break;
      }
      k += UV_RUN_VALUED.has(rargs[k].text) ? 2 : 1;
    }
    if (rargs[k] && ctx.depth < MAX_DEPTH) {
      ctx.depth++;
      try {
        dispatchWords(ctx, rargs.slice(k), cwd);
      } finally {
        ctx.depth--;
      }
    }
    return true;
  }
  if (sub === 'sync' || sub === 'lock') {
    if (sub === 'sync')
      ctx.actions.push({
        kind: 'install',
        manager: 'uv',
        ecosystem: 'pypi',
        packages: [],
        manifest: true,
        cwd,
        ...reg,
      });
    return true;
  }
  if (sub === 'tool') {
    // uv tool run = uvx (docs.astral.sh/uv/guides/tools/): --from, --with, --with-requirements
    const s2 = args[1]?.text;
    if (s2 !== 'run' && s2 !== 'install') return true;
    const targs = args.slice(2);
    const p2 = parseFlags(targs, PIP_VALUED);
    const from = flagValues(targs, '--from');
    const words = [
      ...(from.length ? from : p2.pos.slice(0, 1)),
      ...[...flagValues(targs, '--with'), ...flagValues(targs, '-w')].flatMap(splitWith),
    ];
    const { specs, unreadable } = specsOf(words, 'pypi');
    if (specs.length || unreadable)
      ctx.actions.push(
        s2 === 'run'
          ? {
              kind: 'run_remote',
              manager: 'uv tool run',
              ecosystem: 'pypi',
              packages: specs,
              cwd,
              ...(unreadable ? { unreadable } : {}),
            }
          : {
              kind: 'install',
              manager: 'uv tool',
              ecosystem: 'pypi',
              packages: specs,
              manifest: false,
              cwd,
              global: true,
              ...(unreadable ? { unreadable } : {}),
            },
      );
    if (s2 === 'run') withRequirements(ctx, targs, cwd, 'uv tool run');
    return true;
  }
  if (sub === 'publish') {
    ship(ctx, 'uv', args, cwd);
    return true;
  }
  return false;
}

function poetryPdm(ctx: Ctx, mgr: string, args: Word[], cwd: string): boolean {
  const sub = args[0]?.text;
  const { pos } = parseFlags(args.slice(1), PIP_VALUED);
  if (sub === 'add') {
    // poetry add name@^1.2 / name==1.2
    const specs = pos
      .filter(p => !p.dynamic)
      .map(p => poetrySpec(p.text))
      .filter((s): s is Spec => !!s);
    const unreadable = pos.some(p => p.dynamic);
    if (specs.length || unreadable)
      ctx.actions.push({
        kind: 'install',
        manager: mgr,
        ecosystem: 'pypi',
        packages: specs,
        manifest: false,
        cwd,
        ...(unreadable ? { unreadable } : {}),
      });
    return true;
  }
  if (sub === 'install' || sub === 'sync') {
    ctx.actions.push({ kind: 'install', manager: mgr, ecosystem: 'pypi', packages: [], manifest: true, cwd });
    return true;
  }
  if (sub === 'publish' && mgr === 'poetry') {
    ship(ctx, 'poetry', args, cwd);
    return true;
  }
  return false;
}

// ---------- git ----------

function git(ctx: Ctx, args: Word[], cwd: string): void {
  let i = 0;
  let here = cwd;
  while (i < args.length && args[i].text.startsWith('-')) {
    const t = args[i].text;
    if (t === '-C' && args[i + 1]) {
      if (!args[i + 1].dynamic) here = joinPath(here, args[i + 1].text);
      i += 2;
      continue;
    }
    if (t === '-c' || t === '--git-dir' || t === '--work-tree' || t === '--namespace') {
      i += 2;
      continue;
    }
    i++;
  }
  const sub = args[i]?.text;
  const rest = args.slice(i + 1);
  if (sub === 'add' || sub === 'stage') {
    const { flags, pos } = parseFlags(rest, new Set(['--chmod', '--pathspec-from-file']));
    if (flags.has('-n') || flags.has('--dry-run')) return;
    if (flags.has('-A') || flags.has('--all') || flags.has('-u') || flags.has('--update'))
      ctx.adds.push(joinPath(here, '.'));
    for (const p of pos)
      if (!p.dynamic) ctx.adds.push(joinPath(here, p.text));
      else ctx.adds.push(joinPath(here, '.'));
    return;
  }
  if (sub === 'commit') {
    const { flags } = parseFlags(
      rest,
      new Set([
        '-m',
        '--message',
        '-F',
        '--file',
        '-C',
        '-c',
        '--reuse-message',
        '--author',
        '--date',
        '--fixup',
        '--squash',
        '-t',
        '--template',
        '--cleanup',
        '-S',
        '--trailer',
      ]),
    );
    if (flags.has('--dry-run')) return;
    let all = flags.has('--all');
    for (const k of flags.keys()) if (/^-[a-zA-Z]+$/.test(k) && k.includes('a')) all = true;
    ctx.actions.push({ kind: 'commit', all, adds: [...ctx.adds], cwd: here });
    return;
  }
  if (sub === 'push') {
    const valued = new Set([
      '--repo',
      '-o',
      '--push-option',
      '--receive-pack',
      '--exec',
      '--force-with-lease',
      '--signed',
      '--recurse-submodules',
    ]);
    const flags: string[] = [];
    const pos: string[] = [];
    let unreadable = false;
    for (let k = 0; k < rest.length; k++) {
      const t = rest[k].text;
      if (t.startsWith('-') && !rest[k].quoted) {
        flags.push(t.split('=')[0]);
        if (valued.has(t) && !t.includes('=')) k++;
        continue;
      }
      if (rest[k].dynamic) {
        unreadable = true;
        continue;
      }
      pos.push(t);
    }
    void unreadable;
    ctx.actions.push({ kind: 'push', ...(pos[0] ? { remote: pos[0] } : {}), refs: pos.slice(1), cwd: here, flags });
    return;
  }
  if (sub === 'clone') {
    const { pos } = parseFlags(
      rest,
      new Set([
        '-b',
        '--branch',
        '-o',
        '--origin',
        '--depth',
        '--reference',
        '-c',
        '--config',
        '--template',
        '-u',
        '--upload-pack',
        '--filter',
        '--separate-git-dir',
        '-j',
        '--jobs',
        '--shallow-since',
        '--shallow-exclude',
        '--bundle-uri',
      ]),
    );
    if (pos[0] && !pos[0].dynamic)
      ctx.actions.push({ kind: 'clone', url: pos[0].text, ...(pos[1] && !pos[1].dynamic ? { dir: pos[1].text } : {}) });
  }
}

// ---------- our own CLI (weakening) ----------

function isOurCli(e: string, args: Word[]): boolean {
  if (e === PRODUCT.cliName || e === PRODUCT.shortCliName) return true;
  if (
    e === 'node' &&
    args[0] &&
    !args[0].dynamic &&
    /security-preflight\.m?js$/i.test(args[0].text.replace(/\\/g, '/'))
  )
    return true;
  if (
    (e === 'npx' || e === 'bunx') &&
    args.find(a => !a.text.startsWith('-'))?.text.replace(/@[^@/]*$/, '') === PRODUCT.npmPackage
  )
    return true;
  return false;
}

function ours(ctx: Ctx, args: Word[], cwd: string): void {
  const sub = args[0]?.text;
  const help = args.some(a => a.text === '--help' || a.text === '-h');
  // uninstall removes the hooks; ack confirms dismissals on the person's behalf
  if (sub === 'uninstall' && !help && !args.some(a => a.text === '--dry-run')) {
    ctx.actions.push({ kind: 'weaken', what: 'uninstall', cwd });
    return;
  }
  if (sub === 'ack' && !help) {
    const dir = args[1] && !args[1].text.startsWith('-') && !args[1].dynamic ? joinPath(cwd, args[1].text) : cwd;
    ctx.actions.push({ kind: 'weaken', what: 'ack', cwd: dir });
    return;
  }
  if (sub === 'resolve') {
    const { flags, pos } = parseFlags(args.slice(1), new Set(['--dismiss']));
    const id = pos.find(p => /^f_[a-z0-9]{6}$/.test(p.text))?.text;
    const reason = flags.get('--dismiss');
    const dir = pos.find(p => !/^f_[a-z0-9]{6}$/.test(p.text));
    ctx.actions.push({
      kind: 'weaken',
      what: 'dismiss',
      ...(id ? { finding: id } : {}),
      ...(typeof reason === 'string' ? { reason } : {}),
      cwd: dir && !dir.dynamic ? joinPath(cwd, dir.text) : cwd,
    });
    return;
  }
  if (sub === 'scan') {
    const { flags, pos } = parseFlags(
      args.slice(1),
      new Set(['--format', '--fail-on', '--only', '--output', '--surface', '--project']),
    );
    if (
      flags.get('--baseline') === 'write' ||
      args.some((a, k) => a.text === '--baseline' && args[k + 1]?.text === 'write')
    ) {
      const dir = pos.find(p => p.text !== 'write');
      ctx.actions.push({
        kind: 'weaken',
        what: 'baseline_write',
        cwd: dir && !dir.dynamic ? joinPath(cwd, dir.text) : cwd,
      });
    }
  }
}

// ---------- ship ----------

function flagValue(words: Word[], flag: string): string | null | undefined {
  for (let k = 0; k < words.length; k++) {
    const t = words[k].text;
    if (t === flag) return words[k + 1]?.text ?? null;
    if (t.startsWith(flag + '=')) return t.slice(flag.length + 1);
  }
  return undefined;
}

function hasFlag(words: Word[], spec: string): boolean {
  const eq = spec.indexOf('=');
  if (eq < 0) return words.some(w => w.text === spec || w.text.startsWith(spec + '='));
  const v = flagValue(words, spec.slice(0, eq));
  return typeof v === 'string' && v.toLowerCase() === spec.slice(eq + 1).toLowerCase();
}

function ship(ctx: Ctx, e: string, args: Word[], cwd: string): void {
  if (!SHIP_BINS.has(e)) return;
  if (args.some(a => a.text === '--help' || a.text === '-h' || a.text === 'help' || a.text === '--version')) return;
  const positional = args.filter(a => !a.text.startsWith('-'));
  let best: ShipEntry | null = null;
  for (const s of SHIP_COMMANDS) {
    if (!s.bin.includes(e)) continue;
    if (s.bare) {
      const first = positional[0]?.text;
      if (first !== undefined && !/^[.~/\\]|^[A-Za-z]:[\\/]/.test(first)) continue;
    } else {
      // subcommand words must lead the positionals (flags may sit in between)
      if (!s.args.every((a, k) => positional[k]?.text === a)) continue;
    }
    if (!best || s.args.length > best.args.length) best = s;
  }
  if (!best) return;
  if (best.notShip?.some(f => (f.startsWith('-') ? hasFlag(args, f) : positional.some(p => p.text === f)))) return;
  if (best.requireAny && !best.requireAny.some(f => hasFlag(args, f))) return;
  let target = best.target;
  if (best.production?.some(f => hasFlag(args, f))) target = 'production';
  else if (best.preview?.some(f => hasFlag(args, f))) target = 'preview';
  let config: string | undefined;
  for (const f of best.config ?? []) {
    const v = flagValue(args, f);
    if (typeof v === 'string' && v) {
      config = joinPath(cwd, v);
      break;
    }
  }
  const commandText = [e, ...args.map(a => a.text)].join(' ').slice(0, 300);
  ctx.actions.push({ kind: 'ship', tool: best.tool, target, cwd, ...(config ? { config } : {}), command: commandText });
}

// ---------- fetch and execute ----------

function fetchExecPipeline(ctx: Ctx, cmds: Cmd[]): void {
  let url: string | undefined;
  let downloader = false;
  for (const c of cmds) {
    const s = stripPrefixes(c.words, 'posix');
    const e = s ? exeName(s.words[0]) : null;
    if (!e) continue;
    if (DOWNLOADERS.test(e)) {
      downloader = true;
      url ??= s!.words.map(w => w.text).find(t => /^https?:\/\//i.test(t));
      continue;
    }
    if (downloader && INTERPRETERS.has(e)) {
      // `| python -m json.tool`, `| node -e …` read data, they do not run it; a bare interpreter or `-` runs stdin
      const rest = s!.words.slice(1);
      const before = rest.slice(
        0,
        rest.findIndex(w => w.text === '--') < 0 ? rest.length : rest.findIndex(w => w.text === '--'),
      );
      const evals = before.some(w =>
        ['-c', '-m', '-e', '-p', '--eval', '--print', '-Command', '-command', '-File', '-file'].includes(w.text),
      );
      const script = before.find(w => !w.text.startsWith('-') || w.text === '-');
      const runsStdin = ['iex', 'invoke-expression'].includes(e) || (!evals && (!script || script.text === '-'));
      if (runsStdin) {
        ctx.actions.push({ kind: 'fetch_exec', ...(url ? { url, host: hostOf(url) ?? undefined } : {}) });
        return;
      }
    }
  }
}

/** The URL of a download inside substitutions ('' when no URL is readable), or null when there is no download. */
function downloadIn(subs: Item[][]): string | null {
  for (const list of subs)
    for (const it of list) {
      if (it.t !== 'cmd') continue;
      const st = stripPrefixes(it.words, 'posix');
      const e = st ? exeName(st.words[0]) : null;
      if (e && DOWNLOADERS.test(e)) return st!.words.map(w => w.text).find(t => /^https?:\/\//i.test(t)) ?? '';
    }
  return null;
}

/** poetry add name@^1.2 / name@1.2.3 / name==1.2.3 / name>=1 */
function poetrySpec(t: string): Spec | null {
  const at = t.indexOf('@');
  if (at <= 0) return pypiSpec(t);
  const s = pypiSpec(t.slice(0, at));
  if (!s || !s.name) return s;
  const c = t.slice(at + 1);
  if (/^\d[\w.!+-]*$/.test(c)) return { ...s, raw: t, version: c, range: null };
  return { ...s, raw: t, range: c || null };
}
