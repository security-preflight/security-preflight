// Latency of the built hook on this machine: p50 and p95 over N runs per scenario.
//   node scripts/devtools/measure-gate.mjs [--runs 20] [--ship <project folder>]
// Data, cache and config folders are created under the OS temp folder (or SP_MEASURE_DIR); nothing is written to a
// project. The install scenarios look up a well-known real package (left-pad) on the live registry, and the built-in
// test name (answered locally). Never a made-up name: a stranger could register it.
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const args = process.argv.slice(2);
const runs = Number(args[args.indexOf('--runs') + 1]) || 20;
const shipRoot = args.includes('--ship') ? path.resolve(args[args.indexOf('--ship') + 1]) : null;
const base = process.env.SP_MEASURE_DIR || fs.mkdtempSync(path.join(os.tmpdir(), 'sp-measure-'));
const hook = path.resolve('packages/cli/dist/hook.mjs');
const work = path.join(base, 'proj');
fs.mkdirSync(work, { recursive: true });
fs.writeFileSync(path.join(work, 'package.json'), '{"name":"m","version":"1.0.0"}');

function envFor(tag) {
  return {
    ...process.env,
    SECURITY_PREFLIGHT_DATA_DIR: path.join(base, tag, 'data'),
    SECURITY_PREFLIGHT_CACHE_DIR: path.join(base, tag, 'cache'),
    SECURITY_PREFLIGHT_CONFIG_DIR: path.join(base, tag, 'config'),
    SECURITY_PREFLIGHT_HOME: path.join(base, tag, 'home'),
  };
}

function once(cmd, argv, input, env) {
  return new Promise(res => {
    const t0 = performance.now();
    const p = spawn(cmd, argv, { env, windowsHide: true });
    let out = '';
    p.stdout.on('data', d => (out += d));
    p.on('close', code => res({ ms: performance.now() - t0, out, code }));
    p.stdin.on('error', () => {});
    p.stdin.end(input ?? '');
  });
}

const pct = (xs, p) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)];
};
const rows = [];
async function scenario(name, n, make) {
  const ms = [];
  let sample = '';
  for (let i = 0; i < n; i++) {
    const r = await make(i);
    ms.push(r.ms);
    sample = r.out.slice(0, 80);
  }
  rows.push({
    name,
    n,
    p50: Math.round(pct(ms, 50)),
    p95: Math.round(pct(ms, 95)),
    sample: sample.replace(/\s+/g, ' '),
  });
  console.error(`${name}: p50 ${Math.round(pct(ms, 50))} ms, p95 ${Math.round(pct(ms, 95))} ms`);
}

const claude = (tool, input, cwd = work) =>
  JSON.stringify({
    session_id: 'm',
    cwd,
    permission_mode: 'default',
    hook_event_name: 'PreToolUse',
    tool_name: tool,
    tool_input: input,
  });
const probe = 'left-pad';
const testName = 'security-preflight-test-missing';

await scenario('bare node -e ""', runs, () => once(process.execPath, ['-e', ''], '', process.env));
await scenario('command that is not gated (ls -la)', runs, () =>
  once(process.execPath, [hook, 'claude'], claude('Bash', { command: 'ls -la' }), envFor('plain')),
);
await scenario('write guard (Write, no secret)', runs, () =>
  once(
    process.execPath,
    [hook, 'claude'],
    claude('Write', { file_path: path.join(work, 'src', 'a.ts'), content: 'export const a = 1\n'.repeat(200) }),
    envFor('write'),
  ),
);
await scenario(`install gate, cold (left-pad, live npm, empty cache)`, Math.min(runs, 10), i =>
  once(process.execPath, [hook, 'claude'], claude('Bash', { command: `npm install ${probe}` }), envFor(`cold-${i}`)),
);
await once(process.execPath, [hook, 'claude'], claude('Bash', { command: `npm install ${probe}` }), envFor('warm'));
await scenario('install gate, built-in test name (no lookup)', runs, () =>
  once(process.execPath, [hook, 'claude'], claude('Bash', { command: `npm install ${testName}` }), envFor('test')),
);
await scenario('install gate from cache (left-pad)', runs, () =>
  once(process.execPath, [hook, 'claude'], claude('Bash', { command: `npm install ${probe}` }), envFor('warm')),
);
if (shipRoot) {
  const ship = claude('Bash', { command: 'wrangler deploy' }, shipRoot);
  await scenario('ship gate, cold (empty scan cache and state, live dependency lookups)', 3, i =>
    once(process.execPath, [hook, 'claude'], ship, envFor(`ship-cold-${i}`)),
  );
  await once(process.execPath, [hook, 'claude'], ship, envFor('ship-warm'));
  await scenario('ship gate, warm (scan cache, dependency check fresh)', 10, () =>
    once(process.execPath, [hook, 'claude'], ship, envFor('ship-warm')),
  );
}
console.log(
  JSON.stringify(
    {
      machine: `${os.platform()} ${os.release()} · Node ${process.versions.node} · ${os.cpus()[0]?.model ?? ''}`,
      rows,
    },
    null,
    2,
  ),
);
