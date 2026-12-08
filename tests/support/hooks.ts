// Support for tests that run the built hook: a bundle in a temp folder, local HTTP servers standing in for the
// registries (SECURITY_PREFLIGHT_NET_ORIGIN sends every request to /<original host><path>), silent servers for the
// deadline tests, isolated data/cache/config/home folders, an async process runner (the servers live in-process), and
// helpers that build Claude Code hook input and read its answers.
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo, Socket } from 'node:net';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { expect } from 'vitest';
import { fakeRegistry, type World } from './registry';
import { ROOT } from './fixtures';

export async function buildBundle(): Promise<string> {
  const outdir = fs.mkdtempSync(path.join(os.tmpdir(), 'sp-dist-'));
  const { bundle } = await import(pathToFileURL(path.join(ROOT, 'scripts', 'bundle.mjs')).href);
  await bundle(outdir, ROOT);
  return outdir;
}

export interface Server {
  origin: string;
  close(): Promise<void>;
  calls: string[];
}

async function listen(srv: http.Server, sockets: Set<Socket>): Promise<Server & { srv: http.Server }> {
  srv.on('connection', s => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as AddressInfo).port;
  return {
    srv,
    origin: `http://127.0.0.1:${port}`,
    calls: [],
    close: () =>
      new Promise<void>(r => {
        for (const s of sockets) s.destroy();
        srv.close(() => r());
      }),
  };
}

/** A local stand-in for npm, PyPI, deps.dev and OSV, answering from a fixture world (and the recorded responses). */
export async function registryServer(world: World): Promise<Server> {
  const reg = fakeRegistry(world);
  const sockets = new Set<Socket>();
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => (body += c));
    req.on('end', async () => {
      const m = /^\/([^/]+)(\/.*)$/.exec(req.url ?? '');
      if (!m) {
        res.writeHead(404);
        res.end();
        return;
      }
      const url = `https://${m[1]}${m[2]}`;
      out.calls.push(`${req.method} ${url}`);
      const r = await reg.fetch(url, { method: req.method, body: body || undefined });
      res.writeHead(r.status, { 'content-type': 'application/json' });
      res.end(await r.text());
    });
  });
  const out = await listen(srv, sockets);
  return out;
}

/** A server that accepts connections and never answers ('accept'), or sends headers and then stalls ('headers'). */
export async function silentServer(mode: 'accept' | 'headers'): Promise<Server> {
  const sockets = new Set<Socket>();
  const srv = http.createServer((req, res) => {
    out.calls.push(`${req.method} ${req.url}`);
    if (mode === 'headers') {
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': '100000' });
      res.write('{"');
    }
    // never end
  });
  const out = await listen(srv, sockets);
  return out;
}

export interface Sandbox {
  dir: string;
  env: NodeJS.ProcessEnv;
  home: string;
  data: string;
}

/** Data, cache, config and home folders of our own; no real home, no real harness config. */
export function sandbox(name: string): Sandbox {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sp-${name}-`));
  const home = path.join(dir, 'home');
  fs.mkdirSync(home, { recursive: true });
  const data = path.join(dir, 'data');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    SECURITY_PREFLIGHT_DATA_DIR: data,
    SECURITY_PREFLIGHT_CACHE_DIR: path.join(dir, 'cache'),
    SECURITY_PREFLIGHT_CONFIG_DIR: path.join(dir, 'config'),
    SECURITY_PREFLIGHT_HOME: home,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.invalid',
  };
  // git must not read the developer's global config (a global ignore file would change what the tests see)
  fs.writeFileSync(path.join(dir, 'gitconfig'), '');
  env.GIT_CONFIG_GLOBAL = path.join(dir, 'gitconfig');
  env.XDG_CONFIG_HOME = path.join(dir, 'xdg');
  delete env.SECURITY_PREFLIGHT_OFFLINE;
  delete env.SECURITY_PREFLIGHT_NET_ORIGIN;
  return { dir, env, home, data };
}

export interface Ran {
  code: number | null;
  out: string;
  err: string;
  ms: number;
}

/** Run a process without blocking the event loop (the stand-in servers answer from this process). */
export function runProc(
  cmd: string,
  args: string[],
  opts: { input?: string; env?: NodeJS.ProcessEnv; cwd?: string; timeoutMs?: number } = {},
): Promise<Ran> {
  return new Promise(resolve => {
    const t0 = Date.now();
    const p = spawn(cmd, args, { env: opts.env, cwd: opts.cwd, windowsHide: true });
    let out = '',
      err = '';
    p.stdout.on('data', d => (out += d));
    p.stderr.on('data', d => (err += d));
    const timer = setTimeout(() => p.kill(), opts.timeoutMs ?? 60000);
    p.on('close', code => {
      clearTimeout(timer);
      resolve({ code, out, err, ms: Date.now() - t0 });
    });
    p.stdin.on('error', () => {});
    if (opts.input !== undefined) p.stdin.end(opts.input);
    else p.stdin.end();
  });
}

export function hookRunner(dist: string) {
  const hook = path.join(dist, 'hook.mjs');
  return (adapter: string[], input: unknown, env: NodeJS.ProcessEnv, cwd?: string) =>
    runProc(process.execPath, [hook, ...adapter], {
      input: typeof input === 'string' ? input : JSON.stringify(input),
      env,
      cwd,
    });
}

export function git(cwd: string, env: NodeJS.ProcessEnv, ...args: string[]): Promise<Ran> {
  return runProc('git', args, { cwd, env });
}

export function writeFiles(dir: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text);
  }
}

/** Runs the built CLI (`security-preflight.mjs` in `dist`). */
export function cliRunner(dist: string) {
  const bin = path.join(dist, 'security-preflight.mjs');
  return (args: string[], env: NodeJS.ProcessEnv, cwd: string) =>
    runProc(process.execPath, [bin, ...args], { env, cwd });
}

/** Claude Code PreToolUse input for a shell command; `extra` overrides fields such as permission_mode or tool_name. */
export function claudeShell(command: string, cwd: string, extra: Record<string, unknown> = {}) {
  return {
    session_id: 's1',
    transcript_path: '/dev/null',
    cwd,
    permission_mode: 'default',
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command, description: 'x' },
    tool_use_id: 'toolu_1',
    ...extra,
  };
}

/** Claude Code PreToolUse input for a Write. */
export function claudeWrite(file: string, content: string, cwd: string, extra: Record<string, unknown> = {}) {
  return {
    session_id: 's1',
    cwd,
    permission_mode: 'default',
    hook_event_name: 'PreToolUse',
    tool_name: 'Write',
    tool_input: { file_path: file, content },
    ...extra,
  };
}

/** Claude Code PreToolUse input for an Edit. */
export function claudeEdit(
  file: string,
  oldString: string,
  newString: string,
  cwd: string,
  extra: Record<string, unknown> = {},
) {
  return {
    session_id: 's1',
    cwd,
    permission_mode: 'default',
    hook_event_name: 'PreToolUse',
    tool_name: 'Edit',
    tool_input: { file_path: file, old_string: oldString, new_string: newString },
    ...extra,
  };
}

export interface ClaudeAnswer {
  decision: 'pass' | 'note' | 'ask' | 'deny';
  reason: string;
  context: string;
  system: string;
}

/** Parses a Claude Code hook answer, checking the documented shape and that it never grants permission. */
export function claudeAnswer(out: string): ClaudeAnswer {
  if (!out.trim()) return { decision: 'pass', reason: '', context: '', system: '' };
  const j = JSON.parse(out);
  const h = j.hookSpecificOutput;
  expect(['PreToolUse', 'SessionStart']).toContain(h.hookEventName);
  expect(h.permissionDecision).not.toBe('allow');
  expect(JSON.stringify(j)).not.toMatch(/"(allow|approve)"/);
  return {
    decision: h.permissionDecision ?? 'note',
    reason: h.permissionDecisionReason ?? '',
    context: h.additionalContext ?? '',
    system: j.systemMessage ?? '',
  };
}
