// The hook entry (dist/hook.mjs): `hook.mjs <claude|cursor|generic|git> [event] [args]`. Reads the harness's JSON on
// stdin, runs the gate, prints the answer in the harness's format. Small on purpose: a command that names no program
// the gate cares about, and a write with no secret and no weakening, are answered here (no output) without loading
// the gate; the dependency code and the engine load only when a gate needs them. Fails open: a crash prints nothing
// and exits 0 (generic: a decision with incomplete "error"). Never calls process.exit().
import { failOpen } from '../../../core/src/gate/messages';
import { mightMatter } from '../../../core/src/gate/prefilter';
import { isOurFile, looksFake } from '../../../core/src/gate/write';
import { findSecretFormats } from '../../../core/src/util/secrets';
import { PRODUCT } from '../../../core/src/product';
import { ENV_VAR_RE, guardedKind } from '../../../core/src/gate/weaken';
import * as path from 'node:path';
import { canonicalPath, nativePath, ownDirSpellings, realEnv } from '../gate/paths';
import type { GateEvent } from '../../../core/src/gate/types';
import {
  claudeEvent,
  claudeRender,
  cursorEvent,
  cursorRender,
  genericEvent,
  genericRender,
  gitRender,
  parsePrePush,
  type Rendered,
} from './adapters';

const MAX_STDIN = 16 * 1024 * 1024;
const NONE: Rendered = { stdout: '', stderr: '', exitCode: 0 };

export function readStdin(): Promise<string> {
  return new Promise(resolve => {
    if (process.stdin.isTTY) {
      resolve('');
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    };
    process.stdin.on('data', (c: Buffer) => {
      size += c.length;
      if (size <= MAX_STDIN) chunks.push(c);
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
  });
}

function parse(text: string): any {
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
}

/** Events the gate would answer with silence, recognised without loading it. */
export function quietWithoutGate(ev: GateEvent): boolean {
  // our data and config folders, in both spellings and both separator styles: a command naming them may weaken the gate
  const env = realEnv();
  const dirs = ownDirSpellings(env).flatMap(d => {
    const l = d.toLowerCase();
    return [l, l.replace(/\\/g, '/')];
  });
  if (ev.event === 'before_shell') return !mightMatter(ev.command, dirs);
  if (ev.event === 'before_write') {
    // the file as named, and where it is: the gate recognises our files and folders in either spelling
    const named = path.resolve(nativePath(ev.cwd || '.'), nativePath(ev.file || '.'));
    const real = canonicalPath(named);
    if (isOurFile(ev.file) || guardedKind(ev.file) || isOurFile(real) || guardedKind(real)) return false;
    const files = [named, real].map(f => f.toLowerCase().replace(/\\/g, '/'));
    if (dirs.some(d => files.some(f => f.startsWith(d.replace(/\\/g, '/'))))) return false;
    if (ev.texts.some(t => typeof t === 'string' && ENV_VAR_RE.test(t))) return false;
    for (const t of ev.texts) {
      if (typeof t !== 'string') continue;
      if (t.includes(PRODUCT.ignoreComment)) return false;
      if (
        findSecretFormats(t.length > 4 * 1024 * 1024 ? t.slice(0, 4 * 1024 * 1024) : t).some(
          m => !m.review && !looksFake(m.value),
        )
      )
        return false;
    }
    return true;
  }
  return false;
}

export async function hookMain(argv: string[]): Promise<Rendered> {
  const adapter = argv[0];
  try {
    if (adapter === 'git') {
      const { runEvent } = await import('../gate/run');
      const hookName = argv[1];
      const cwd = process.cwd();
      if (hookName === 'pre-commit') return gitRender(await runEvent({ event: 'git_pre_commit', cwd }));
      if (hookName === 'pre-push') {
        const updates = parsePrePush(await readStdin());
        return gitRender(await runEvent({ event: 'git_pre_push', cwd, remote: argv[2], url: argv[3], updates }));
      }
      return NONE;
    }
    const j = parse(await readStdin());
    if (!j || typeof j !== 'object')
      return adapter === 'generic' ? genericRender(failOpen('none', 'error', true, 'this input (not JSON)')) : NONE;
    let ev: GateEvent | null = null;
    if (adapter === 'claude') ev = claudeEvent(j);
    else if (adapter === 'cursor') ev = cursorEvent(j, argv[1]);
    else if (adapter === 'generic') ev = genericEvent(j);
    if (!ev)
      return adapter === 'generic'
        ? genericRender(failOpen('none', 'error', true, 'this input (unknown event)'))
        : NONE;
    if (adapter !== 'generic' && quietWithoutGate(ev)) return NONE;
    const { runEvent } = await import('../gate/run');
    const d = await runEvent(ev);
    if (adapter === 'claude') return claudeRender(d, ev);
    if (adapter === 'cursor') return cursorRender(d, ev);
    return genericRender(d);
  } catch {
    return adapter === 'generic' ? genericRender(failOpen('none', 'error', true, 'this action')) : NONE;
  }
}

export async function runHookProcess(argv: string[]): Promise<void> {
  const r = await hookMain(argv);
  if (r.stdout) process.stdout.write(r.stdout + '\n');
  if (r.stderr) process.stderr.write(r.stderr);
  process.exitCode = r.exitCode;
  // stdin may still hold a reader: let the process end
  try {
    process.stdin.pause();
    process.stdin.unref?.();
  } catch {
    /* ignore */
  }
}
