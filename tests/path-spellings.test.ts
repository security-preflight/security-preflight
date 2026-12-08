// One folder, two spellings: the real path and a link to it (a junction on Windows, a symbolic link elsewhere). State,
// the home folder and the hook entries are the same whichever spelling a harness, a git hook or a command uses.
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  buildBundle,
  sandbox,
  hookRunner,
  cliRunner,
  git,
  writeFiles,
  claudeShell,
  claudeWrite,
  claudeEdit,
  claudeAnswer,
} from './support/hooks';
import { FAKE } from './support/fake';

let run: ReturnType<typeof hookRunner>;
let cli: ReturnType<typeof cliRunner>;
beforeAll(async () => {
  const dist = await buildBundle();
  run = hookRunner(dist);
  cli = cliRunner(dist);
}, 120000);

/** A second spelling of `target`: a link next to it. */
function linkTo(target: string, name: string): string {
  const link = path.join(path.dirname(target), name);
  fs.symlinkSync(target, link, 'junction');
  return link;
}

// A small Worker with one confirmed high finding (request input pasted into SQL).
const WORKER_FILES = {
  'wrangler.jsonc': JSON.stringify({
    name: 'spelling-fixture',
    main: 'src/index.ts',
    compatibility_date: '2026-06-01',
    d1_databases: [{ binding: 'DB', database_name: 'app', database_id: '00000000-0000-0000-0000-000000000001' }],
  }),
  'src/index.ts':
    "import { Hono } from 'hono'\nconst app = new Hono()\napp.get('/api/q', async (c) => c.json(await c.env.DB.prepare(`SELECT * FROM t WHERE a = '${c.req.query('a')}'`).all()))\nexport default app\n",
  '.gitignore': '.env\nnode_modules\n',
};

async function workerRepo(dir: string, env: NodeJS.ProcessEnv): Promise<void> {
  writeFiles(dir, WORKER_FILES);
  await git(dir, env, 'init', '-q', '-b', 'main');
  await git(dir, env, 'add', '-A');
  await git(dir, env, 'commit', '-q', '-m', 'init');
}

describe('one folder, two spellings', () => {
  it('a dismissal the gate saw on the real path is recorded as by agent when resolve runs through a link', async () => {
    const sb = sandbox('spell-dismiss');
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    const repo = path.join(sb.dir, 'repo');
    await workerRepo(repo, env);
    const link = linkTo(repo, 'repo-link');
    const first = claudeAnswer((await run(['claude'], claudeShell('wrangler deploy', repo), env)).out);
    expect(first.decision).toBe('note');
    const id = /(f_[a-z0-9]{6})\s+high\s+INJ001/.exec(first.context)?.[1] ?? '';
    expect(id).toMatch(/^f_/);
    const reason = 'the value is a constant from an allowlist';
    const asked = claudeAnswer(
      (await run(['claude'], claudeShell(`security-preflight resolve ${id} --dismiss "${reason}"`, repo), env)).out,
    );
    expect(asked.decision).toBe('ask');
    const r = await cli(['resolve', id, '--dismiss', reason, link], env, link);
    expect(r.out).toMatch(/by agent/);
    // the person was asked through the gate: the next deploy, through either spelling, does not ask again
    expect((await run(['claude'], claudeShell('wrangler deploy', repo), env)).out).toBe('');
    expect((await run(['claude'], claudeShell('wrangler deploy', link), env)).out).toBe('');
  });

  it('the baseline init records through a link keeps the first deploy on the real path quiet', async () => {
    const sb = sandbox('spell-init');
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    const repo = path.join(sb.dir, 'repo');
    await workerRepo(repo, env);
    const link = linkTo(repo, 'repo-link');
    const init = await cli(['init', '--agent', 'claude', '--yes'], env, link);
    expect(init.code, init.err).toBe(0);
    expect(init.out).toMatch(/recorded as the baseline/);
    expect(fs.readdirSync(path.join(sb.data, 'state'))).toHaveLength(1);
    expect((await run(['claude'], claudeShell('wrangler deploy', repo), env)).out).toBe('');
    expect(fs.readdirSync(path.join(sb.data, 'state'))).toHaveLength(1);
  });

  it('the home folder is not a project whether the folder or the home setting goes through a link', async () => {
    const sb = sandbox('spell-home');
    const key = FAKE.stripe_live();
    writeFiles(sb.home, {
      'wrangler.toml': 'name = "x"\nmain = "index.js"\n',
      'index.js': `export const k = '${key}'\n`,
    });
    const homeLink = linkTo(sb.home, 'home-link');
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    const viaLink = { ...env, SECURITY_PREFLIGHT_HOME: homeLink };
    expect((await run(['claude'], claudeShell('wrangler deploy', sb.home), viaLink)).out).toBe('');
    expect((await run(['claude'], claudeShell('wrangler deploy', homeLink), env)).out).toBe('');
    expect((await run(['claude'], claudeShell('git push origin main', homeLink), env)).out).toBe('');
    // a project below the home folder is still a project, in either spelling
    const proj = path.join(sb.home, 'proj');
    writeFiles(proj, { 'wrangler.toml': 'name = "p"\nmain = "index.js"\n', 'index.js': `export const k = '${key}'\n` });
    expect((await run(['claude'], claudeShell('wrangler deploy', path.join(homeLink, 'proj')), env)).out).not.toBe('');
  });

  it('a settings file in a linked .claude folder is still recognised as holding the hook entries', async () => {
    const sb = sandbox('spell-settings');
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    const real = path.join(sb.home, 'dotfiles-claude');
    writeFiles(real, { 'settings.json': JSON.stringify({ model: 'a' }, null, 2) + '\n' });
    fs.symlinkSync(real, path.join(sb.home, '.claude'), 'junction');
    const proj = path.join(sb.dir, 'proj');
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}' });
    const init = await cli(['init', '--agent', 'claude', '--yes', '--no-first-scan'], env, proj);
    expect(init.code, init.err).toBe(0);
    const installed = fs.readFileSync(path.join(real, 'settings.json'), 'utf8');
    expect(installed).toMatch(/hook\.mjs/);
    const settings = path.join(sb.home, '.claude', 'settings.json');
    const rm = claudeAnswer((await run(['claude'], claudeShell('rm ~/.claude/settings.json', proj), env)).out);
    expect(rm.decision).toBe('ask');
    expect(rm.reason).toMatch(/holds the security hooks/);
    const write = claudeAnswer((await run(['claude'], claudeWrite(settings, '{ "model": "a" }\n', proj), env)).out);
    expect(write.decision).toBe('ask');
    expect(write.reason).toMatch(/without Security Preflight's hook entries/);
    const line = installed.split('\n').find(l => /hook\.mjs/.test(l))!;
    const edit = claudeAnswer((await run(['claude'], claudeEdit(settings, line, '', proj), env)).out);
    expect(edit.decision).toBe('ask');
    expect(edit.reason).toMatch(/removes Security Preflight's hook entry/);
  });

  it('uninstall on the real path removes a project install recorded through a link, listing each file once', async () => {
    const sb = sandbox('spell-uninstall');
    const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
    const proj = path.join(sb.dir, 'proj');
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}' });
    await git(proj, env, 'init', '-q', '-b', 'main');
    writeFiles(sb.home, { '.claude/settings.json': '{}\n' });
    const link = linkTo(proj, 'proj-link');
    const init = await cli(['init', '--agent', 'claude', '--scope', 'project', '--yes', '--no-first-scan'], env, link);
    expect(init.code, init.err).toBe(0);
    // the install list names the files through the link, as an install run from the link may have recorded them
    const manifestFile = path.join(sb.data, 'installed.json');
    const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
    for (const e of manifest.entries) e.file = path.join(link, path.relative(fs.realpathSync.native(proj), e.file));
    fs.writeFileSync(manifestFile, JSON.stringify(manifest, null, 2));
    const local = path.join(proj, '.claude', 'settings.local.json');
    expect(fs.existsSync(local)).toBe(true);
    const r = await cli(['uninstall', '--scope', 'project', '--yes'], env, proj);
    expect(r.code, r.err).toBe(0);
    expect(r.out.split('\n').filter(l => l.includes('settings.local.json'))).toHaveLength(1);
    expect(fs.existsSync(local)).toBe(false);
    expect(fs.readFileSync(path.join(sb.home, '.claude', 'settings.json'), 'utf8')).toBe('{}\n');
  });
});
