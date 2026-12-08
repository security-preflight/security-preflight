// git for the gate: execFile with fixed arguments and `--` before paths; nothing from the repository is interpolated
// into a shell. Every call has a timeout and can be cancelled when a gate's deadline fires.
import { execFile, type ChildProcess } from 'node:child_process';

const live = new Set<ChildProcess>();

export interface GitResult {
  code: number;
  out: string;
  err: string;
}

export function git(
  args: string[],
  cwd: string,
  opts: { timeoutMs?: number; input?: string; maxBuffer?: number } = {},
): Promise<GitResult> {
  return new Promise(resolve => {
    let child: ChildProcess;
    try {
      child = execFile(
        'git',
        args,
        {
          cwd,
          timeout: opts.timeoutMs ?? 4000,
          windowsHide: true,
          maxBuffer: opts.maxBuffer ?? 32 * 1024 * 1024,
          encoding: 'utf8',
          env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
        },
        (err: any, stdout, stderr) => {
          live.delete(child);
          resolve({
            code: err ? (typeof err.code === 'number' ? err.code : -1) : 0,
            out: String(stdout ?? ''),
            err: String(stderr ?? ''),
          });
        },
      );
    } catch {
      resolve({ code: -1, out: '', err: 'git not available' });
      return;
    }
    live.add(child);
    if (opts.input !== undefined) {
      child.stdin?.on('error', () => {});
      child.stdin?.end(opts.input);
    }
  });
}

/** Kill every git process still running (a deadline fired). */
export function killGit(): void {
  for (const c of live) {
    try {
      c.kill();
    } catch {
      /* gone */
    }
  }
  live.clear();
}

export async function gitTop(cwd: string): Promise<string | null> {
  const r = await git(['rev-parse', '--show-toplevel'], cwd, { timeoutMs: 3000 });
  return r.code === 0 ? r.out.trim() : null;
}

/** Is this path ignored by git? true / false, or null when git cannot tell (no repository). */
export async function isIgnored(file: string, cwd: string): Promise<boolean | null> {
  const r = await git(['check-ignore', '-q', '--', file], cwd, { timeoutMs: 1500 });
  if (r.code === 0) return true;
  if (r.code === 1) return false;
  return null;
}

/** Destination branch names of a `git push` (from the arguments, and read-only from git). */
export async function pushTargets(
  cwd: string,
  remote: string | undefined,
  refs: string[],
): Promise<{ remote: string; branches: string[] }> {
  const rem = remote ?? 'origin';
  const out: string[] = [];
  const current = async () => {
    const r = await git(['symbolic-ref', '--quiet', '--short', 'HEAD'], cwd, { timeoutMs: 2000 });
    return r.code === 0 ? r.out.trim() : null;
  };
  if (!refs.length) {
    const up = await git(['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}'], cwd, { timeoutMs: 2000 });
    if (up.code === 0 && up.out.trim().includes('/')) out.push(up.out.trim().split('/').slice(1).join('/'));
    else {
      const c = await current();
      if (c) out.push(c);
    }
  }
  for (let r of refs) {
    r = r.replace(/^\+/, '');
    if (r.startsWith(':')) continue; // delete
    let dst = r.includes(':') ? r.slice(r.indexOf(':') + 1) : r;
    if (dst === 'HEAD' || dst === '@') {
      const c = await current();
      if (!c) continue;
      dst = c;
    }
    if (dst.startsWith('refs/tags/')) continue;
    dst = dst.replace(/^refs\/heads\//, '');
    if (dst) out.push(dst);
  }
  return { remote: rem, branches: [...new Set(out)] };
}

export async function defaultBranch(cwd: string, remote: string): Promise<string[]> {
  const r = await git(['symbolic-ref', '--quiet', '--short', `refs/remotes/${remote}/HEAD`], cwd, { timeoutMs: 2000 });
  if (r.code === 0 && r.out.includes('/')) return [r.out.trim().split('/').slice(1).join('/')];
  const cfg = await git(['config', '--get', 'init.defaultBranch'], cwd, { timeoutMs: 2000 });
  const names = new Set(['main', 'master']);
  if (cfg.code === 0 && cfg.out.trim()) names.add(cfg.out.trim());
  return [...names];
}
