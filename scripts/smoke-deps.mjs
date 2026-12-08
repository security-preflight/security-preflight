// Live smoke test of the dependency checks against the real registries (not part of npm test).
// Run after `npm run build`:  node scripts/smoke-deps.mjs
// Network: registry.npmjs.org, api.npmjs.org, pypi.org, api.deps.dev, api.osv.dev. Only package names and versions are sent.
import { spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CLI = 'packages/cli/dist/security-preflight.mjs';
const env = {
  ...process.env,
  SECURITY_PREFLIGHT_CACHE_DIR: process.env.SECURITY_PREFLIGHT_CACHE_DIR || mkdtempSync(join(tmpdir(), 'sp-smoke-')),
};
delete env.SECURITY_PREFLIGHT_OFFLINE;

const CASES = [
  ['npm:react', 'ok', []],
  ['npm:left-pad@1.3.0', 'caution', ['DEP008']],
  ['npm:lodash@4.17.15', 'caution', ['DEP003']],
  ['npm:crossenv', 'block', ['DEP002']],
  ['npm:security-preflight-test-missing', 'block', ['DEP001']], // built-in test name: never a made-up name on a public registry
  ['npm:@semgrep/mcp', 'block', ['DEP010']],
  ['npm:gitleaks', 'caution', ['DEP011']],
  ['pypi:requests==2.32.3', 'ok', []],
  ['pypi:security-preflight-test-missing', 'block', ['DEP001']],
];

function run(args) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [CLI, 'packages', ...args, '--json'], { encoding: 'utf8', env });
  return { ms: Date.now() - t0, code: r.status, out: r.stdout ? JSON.parse(r.stdout) : null, err: r.stderr };
}

let failed = 0;
const res = run(CASES.map(c => c[0]));
console.log(
  `9 cases in one call: ${res.ms} ms, exit ${res.code}, status ${res.out?.status}${res.out?.note ? ' (' + res.out.note + ')' : ''}`,
);
for (const [arg, verdict, rules] of CASES) {
  const name = arg
    .replace(/^(npm|pypi):/, '')
    .replace(/(==|@)[\d.]+$/, '')
    .toLowerCase();
  const row = res.out?.packages.find(p => p.name === name);
  const got = row ? `${row.verdict} ${row.reasons.map(r => r.rule).join(',')}` : 'missing row';
  const ok = row && row.verdict === verdict && rules.every(r => row.reasons.some(x => x.rule === r));
  if (!ok) failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${arg.padEnd(36)} expected ${verdict} ${rules.join(',')}; got ${got}`);
}

// speed: 50 popular names, cold then from cache
const fifty = [
  'react',
  'react-dom',
  'lodash',
  'express',
  'axios',
  'chalk',
  'commander',
  'debug',
  'semver',
  'uuid',
  'dotenv',
  'zod',
  'typescript',
  'vite',
  'esbuild',
  'eslint',
  'prettier',
  'jest',
  'vitest',
  'next',
  'vue',
  'svelte',
  'hono',
  'fastify',
  'koa',
  'mongoose',
  'pg',
  'mysql2',
  'redis',
  'ioredis',
  'jsonwebtoken',
  'bcryptjs',
  'cors',
  'helmet',
  'morgan',
  'yargs',
  'glob',
  'rimraf',
  'minimist',
  'ws',
  'socket.io',
  'date-fns',
  'dayjs',
  'moment',
  'classnames',
  'clsx',
  'tailwindcss',
  'postcss',
  'autoprefixer',
  'sharp',
].map(n => 'npm:' + n);
const env2 = { ...env, SECURITY_PREFLIGHT_CACHE_DIR: mkdtempSync(join(tmpdir(), 'sp-smoke50-')) };
const cold = (() => {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [CLI, 'packages', ...fifty, '--json'], { encoding: 'utf8', env: env2 });
  return { ms: Date.now() - t0, out: JSON.parse(r.stdout) };
})();
const warm = (() => {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [CLI, 'packages', ...fifty, '--json'], { encoding: 'utf8', env: env2 });
  return { ms: Date.now() - t0, out: JSON.parse(r.stdout) };
})();
console.log(
  `50 names cold: ${cold.ms} ms total process (lookups ${cold.out.ms} ms, ${cold.out.status}); warm: ${warm.ms} ms total process (lookups ${warm.out.ms} ms)`,
);
console.log(
  `verdicts: ${Object.entries(cold.out.packages.reduce((a, p) => ((a[p.verdict] = (a[p.verdict] || 0) + 1), a), {}))
    .map(([k, v]) => k + ' ' + v)
    .join(', ')}`,
);
for (const p of cold.out.packages.filter(p => p.verdict !== 'ok'))
  console.log(`   ${p.verdict} ${p.name}: ${p.reasons.map(r => r.rule + ' ' + r.title).join('; ')}`);
if (failed) {
  console.log(`${failed} ${failed === 1 ? 'case' : 'cases'} failed`);
  process.exitCode = 1;
}
