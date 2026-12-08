// init: which agents it sets up, what it says about Cursor, and the first check of a project. Temporary homes only;
// registries are local stand-ins.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  buildBundle,
  registryServer,
  sandbox,
  hookRunner,
  cliRunner,
  git,
  writeFiles,
  claudeShell,
  type Server,
} from './support/hooks';
import { planInit, type SetupEnv } from '../packages/cli/src/commands/setup';
import type { World } from './support/registry';

const LONG_AGO = '2019-01-01T00:00:00Z';
const WORLD: World = {
  npm: { 'sp-fixture-fine': { versions: { '1.2.0': { published: LONG_AGO } }, created: LONG_AGO, downloads: 50_000 } },
};

let dist = '';
let reg: Server;
let run: ReturnType<typeof hookRunner>;
let cli: ReturnType<typeof cliRunner>;
beforeAll(async () => {
  dist = await buildBundle();
  run = hookRunner(dist);
  cli = cliRunner(dist);
  reg = await registryServer(WORLD);
}, 120000);
afterAll(async () => {
  await reg?.close();
});

const online = (env: NodeJS.ProcessEnv) => ({ ...env, SECURITY_PREFLIGHT_NET_ORIGIN: reg.origin });

describe('init: agents', () => {
  const sb = sandbox('init-agents');
  it('--agent auto sets up Claude Code only, and names Cursor hooks as experimental', () => {
    const home = path.join(sb.dir, 'home-auto');
    writeFiles(home, { '.claude/settings.json': '{}', '.cursor/hooks.json': '{}' });
    const se = (vars: NodeJS.ProcessEnv): SetupEnv => ({
      home,
      platform: process.platform,
      vars,
      cwd: sb.dir,
      nodePath: process.execPath,
      distDir: dist,
      now: new Date(),
    });
    const plan = planInit(
      { agents: 'auto', scope: 'user', gitHooks: false, agentsMd: false },
      se({ ...sb.env, PATH: '' }),
    );
    expect(plan.changes.map(c => path.basename(c.file))).toEqual(['settings.json']);
    expect(plan.notes.join('\n')).toMatch(
      /Cursor was found but not set up: Cursor hooks are experimental.*not yet run in a real Cursor.*--agent cursor/,
    );
    fs.rmSync(path.join(home, '.claude'), { recursive: true });
    const none = planInit(
      { agents: 'auto', scope: 'user', gitHooks: false, agentsMd: false },
      se({ ...sb.env, PATH: '' }),
    );
    expect(none.changes).toEqual([]);
    expect(none.notes.join('\n')).toMatch(/Claude Code was not found/);
    const explicit = planInit(
      { agents: ['cursor'], scope: 'user', gitHooks: false, agentsMd: false },
      se({ ...sb.env, PATH: '' }),
    );
    expect(explicit.notes.join('\n')).toMatch(/experimental/);
  });
  it('doctor says Cursor hooks are experimental', async () => {
    const proj = path.join(sb.dir, 'cur');
    fs.mkdirSync(proj, { recursive: true });
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    expect((await cli(['init', '--agent', 'cursor', '--yes', '--no-first-scan'], env, proj)).code).toBe(0);
    const d = await cli(['doctor', '--json'], env, proj);
    const j = JSON.parse(d.out);
    expect(j.checks.find((c: any) => c.name === 'Cursor (user) hooks').detail).toMatch(/experimental/);
    expect(j.ok, d.out).toBe(true);
    await cli(['uninstall', '--yes', '--purge'], env, proj);
  });
});

describe('init: the first check', () => {
  it('records the baseline with dependency lookups in a project, so the first deploy is quiet and warm', async () => {
    const sb = sandbox('init-first');
    const proj = path.join(sb.dir, 'proj');
    writeFiles(proj, {
      'wrangler.jsonc': JSON.stringify({
        name: 'x',
        main: 'src/index.ts',
        compatibility_date: '2026-06-01',
        d1_databases: [{ binding: 'DB', database_name: 'app', database_id: '00000000-0000-0000-0000-000000000001' }],
      }),
      'src/index.ts':
        "import { Hono } from 'hono'\nconst app = new Hono()\napp.get('/api/q', async (c) => c.json(await c.env.DB.prepare(`SELECT * FROM t WHERE a = '${c.req.query('a')}'`).all()))\nexport default app\n",
      'package.json': JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { 'sp-fixture-fine': '1.2.0' } }),
    });
    await git(proj, sb.env, 'init', '-q', '-b', 'main');
    const before = reg.calls.length;
    const r = await cli(['init', '--agent', 'claude', '--yes'], online(sb.env), proj);
    expect(r.code, r.err).toBe(0);
    expect(r.out).toMatch(/It found 1 existing finding that would block.*recorded as the baseline/s);
    expect(r.out).toMatch(/INJ001/);
    expect(r.out).toMatch(/The gate blocks only new findings/);
    expect(reg.calls.slice(before).some(c => c.includes('sp-fixture-fine'))).toBe(true);
    const stateDir = path.join(sb.data, 'state');
    const st = JSON.parse(fs.readFileSync(path.join(stateDir, fs.readdirSync(stateDir)[0], 'state.json'), 'utf8'));
    expect(Object.keys(st.known)).toHaveLength(1);
    expect(st.depCheck).toBeTruthy();
    // the first deploy: the one-time notice was already given by init
    expect((await run(['claude'], claudeShell('wrangler deploy', proj), online(sb.env))).out).toBe('');
    // a second init says when the baseline was recorded
    expect((await cli(['init', '--agent', 'claude', '--yes'], online(sb.env), proj)).out).toMatch(
      /The baseline for .* was recorded at/,
    );
  });
  it('is skipped with --no-first-scan, and outside a project nothing is said about findings', async () => {
    const sb = sandbox('init-nofirst');
    const proj = path.join(sb.dir, 'proj');
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}' });
    const a = await cli(['init', '--agent', 'claude', '--yes', '--no-first-scan'], online(sb.env), proj);
    expect(a.out).not.toMatch(/known|first check/i);
    expect(fs.existsSync(path.join(sb.data, 'state'))).toBe(false);
    const empty = path.join(sb.dir, 'not-a-project');
    fs.mkdirSync(empty, { recursive: true });
    const b = await cli(['init', '--agent', 'claude', '--yes'], online(sb.env), empty);
    expect(b.code).toBe(0);
    expect(b.out).not.toMatch(/known|existing problem|blocks only new/i);
  });
});
