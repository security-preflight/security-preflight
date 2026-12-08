// Commit gate: confirmed secrets and newly tracked env or key files in what is about to be committed: what is
// staged, tracked changes when -a is used, and paths added earlier in the same command. Only added lines are read, so
// a secret that was already committed earlier is not a new problem here (the ship gate and `scan` report it).
import * as fs from 'node:fs';
import * as path from 'node:path';
import { findSecretFormats } from '../../../core/src/util/secrets';
import { plural } from '../../../core/src/util/plural';
import { clean, makeDecision, pass } from '../../../core/src/gate/messages';
import { looksFake } from '../../../core/src/gate/write';
import type { GateDecision } from '../../../core/src/gate/types';
import { git, gitTop } from './git';
import { canonicalPath } from './paths';

const SECRET_FILE =
  /(^|\/)(\.env(\.[\w.-]+)?|\.?secrets\.(json|ya?ml|toml)|\.dev\.vars(\.[\w.-]+)?|[^/]+\.(pem|key|p8|p12|pfx|keystore|jks)|id_(rsa|ed25519|ecdsa)|credentials\.json|[^/]*service[-_]?account[^/]*\.json|[^/]*firebase-adminsdk[^/]*\.json)$/i;
const EXAMPLE = /\.(example|sample|template|defaults?|dist|schema)$/i;
const SKIP =
  /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Cargo\.lock)$|\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|woff2?|ttf|mp4|mp3|wasm|lockb)$/i;
const MAX_FILE = 2 * 1024 * 1024;

interface Hit {
  file: string;
  line: number;
  what: string;
}

/** Added lines per file from a unified diff with -U0. */
export function addedLines(diff: string): Map<string, Array<{ line: number; text: string }>> {
  const out = new Map<string, Array<{ line: number; text: string }>>();
  let file: string | null = null;
  let ln = 0;
  for (const raw of diff.split('\n')) {
    const l = raw.replace(/\r$/, '');
    if (l.startsWith('+++ ')) {
      const p = l.slice(4);
      file = p === '/dev/null' ? null : p.replace(/^b\//, '').replace(/^"(.*)"$/, '$1');
      continue;
    }
    if (l.startsWith('@@')) {
      const m = /\+(\d+)/.exec(l);
      ln = m ? Number(m[1]) : 0;
      continue;
    }
    if (!file) continue;
    if (l.startsWith('+')) {
      const arr = out.get(file) ?? [];
      arr.push({ line: ln, text: l.slice(1) });
      out.set(file, arr);
      ln++;
    } else if (!l.startsWith('-') && !l.startsWith('\\')) ln++;
  }
  return out;
}

function scanAdded(file: string, lines: Array<{ line: number; text: string }>, hits: Hit[]): void {
  if (SKIP.test(file)) return;
  const text = lines.map(x => x.text).join('\n');
  if (text.length > MAX_FILE) return;
  const starts: number[] = [];
  let pos = 0;
  for (const x of lines) {
    starts.push(pos);
    pos += x.text.length + 1;
  }
  for (const m of findSecretFormats(text)) {
    if (m.review || looksFake(m.value)) continue;
    let k = 0;
    while (k + 1 < starts.length && starts[k + 1] <= m.start) k++;
    hits.push({ file, line: lines[k]?.line ?? 1, what: `${m.label} (${m.type})` });
    if (hits.length > 20) return;
  }
}

export interface CommitInput {
  cwd: string;
  all: boolean;
  adds: string[];
  stagedOnly: boolean;
}

export async function commitGate(inp: CommitInput): Promise<GateDecision> {
  const top = await gitTop(inp.cwd);
  if (!top) return pass('commit');
  const hits: Hit[] = [];
  const newFiles: string[] = [];
  const diffArgs = [
    '-c',
    'core.quotepath=false',
    'diff',
    '-U0',
    '--no-color',
    '--no-ext-diff',
    '--no-renames',
    '--diff-filter=ACMR',
  ];
  const staged = await git([...diffArgs.slice(0, 3), '--cached', ...diffArgs.slice(3)], top, { timeoutMs: 4000 });
  for (const [f, l] of addedLines(staged.out)) scanAdded(f, l, hits);
  const stagedNew = await git(
    ['-c', 'core.quotepath=false', 'diff', '--cached', '--name-only', '--diff-filter=A', '-z'],
    top,
    { timeoutMs: 3000 },
  );
  newFiles.push(...stagedNew.out.split('\0').filter(Boolean));
  if (!inp.stagedOnly) {
    // Compare real paths: a command may run in a folder reached through a link, while git reports the real one.
    const realTop = canonicalPath(top);
    const relAdds = inp.adds
      .map(a => path.relative(realTop, canonicalPath(path.resolve(inp.cwd, a))).replace(/\\/g, '/') || '.')
      .filter(r => !r.startsWith('..'));
    if (inp.all || relAdds.length) {
      // tracked changes that -a or `git add <path>` will stage
      const pathspec = inp.all ? [] : relAdds;
      const unstaged = await git([...diffArgs, '--', ...pathspec], top, { timeoutMs: 4000 });
      for (const [f, l] of addedLines(unstaged.out)) scanAdded(f, l, hits);
    }
    if (relAdds.length) {
      // untracked files that `git add <path>` will start tracking: all their lines are new
      const untracked = await git(
        ['-c', 'core.quotepath=false', 'ls-files', '-o', '--exclude-standard', '-z', '--', ...relAdds],
        top,
        { timeoutMs: 4000 },
      );
      for (const f of untracked.out.split('\0').filter(Boolean).slice(0, 500)) {
        newFiles.push(f);
        try {
          const abs = path.join(top, f);
          const st = fs.statSync(abs);
          if (st.size > MAX_FILE || SKIP.test(f)) continue;
          const t = fs.readFileSync(abs, 'utf8');
          if (t.includes('\u0000')) continue;
          scanAdded(
            f,
            t.split(/\r?\n/).map((text, i) => ({ line: i + 1, text })),
            hits,
          );
        } catch {
          /* unreadable */
        }
      }
    }
  }
  const secretFiles = [...new Set(newFiles)].filter(f => SECRET_FILE.test(f) && !EXAMPLE.test(f));
  if (!hits.length && !secretFiles.length) return pass('commit');
  const lines = [
    `Security Preflight blocked this commit:`,
    ...secretFiles.slice(0, 6).map(f => `- ${clean(f, 120)}: a secrets file about to be tracked by git`),
    ...hits.slice(0, 12).map(h => `- ${clean(h.file, 120)}:${h.line}  ${h.what}`),
    `Keep secrets out of git: put them in a git-ignored file (.env, .dev.vars) or the platform's secret store, remove them from the staged files (git restore --staged <file>, add the file to .gitignore), then commit again. A key that was real must be rotated.`,
  ];
  const n = hits.length + secretFiles.length;
  return makeDecision(
    'commit',
    'deny',
    lines,
    `Security Preflight blocked a commit: ${plural(n, 'hardcoded secret or secrets file', 'hardcoded secrets or secrets files')} about to be committed.`,
  );
}
