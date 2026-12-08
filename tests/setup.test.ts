// init, doctor and uninstall, only ever in temporary homes and temporary projects (never the real home,
// never a real ~/.claude or ~/.cursor).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { buildBundle, registryServer, sandbox, cliRunner, git, writeFiles, type Server } from './support/hooks';
import {
  planInit,
  applyPlan,
  planUninstall,
  applyUninstall,
  isOurs,
  type SetupEnv,
} from '../packages/cli/src/commands/setup';

let dist = '';
let reg: Server;
let cli: ReturnType<typeof cliRunner>;
beforeAll(async () => {
  dist = await buildBundle();
  cli = cliRunner(dist);
  reg = await registryServer({ npm: {} });
}, 120000);
afterAll(async () => {
  await reg?.close();
});

const USER_SETTINGS = {
  model: 'some-model',
  permissions: { allow: ['Bash(git status)'] },
  hooks: {
    PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo user-hook' }] }],
    Stop: [{ hooks: [{ type: 'command', command: 'echo stop' }] }],
  },
};

describe('init, doctor, uninstall in a temporary home', () => {
  const sb = sandbox('setup');
  const proj = path.join(sb.dir, 'proj');
  const claudeUser = path.join(sb.home, '.claude', 'settings.json');
  const cursorUser = path.join(sb.home, '.cursor', 'hooks.json');
  const original = JSON.stringify(USER_SETTINGS, null, 2) + '\n';
  beforeAll(async () => {
    writeFiles(sb.home, { '.claude/settings.json': original });
    fs.mkdirSync(path.join(sb.home, '.cursor'), { recursive: true });
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}', 'src/index.ts': 'export {}\n' });
    await git(proj, sb.env, 'init', '-q', '-b', 'main');
  });
  const env = () => ({ ...sb.env, SECURITY_PREFLIGHT_NET_ORIGIN: reg.origin });
  it('the real home is never the target', () => {
    expect(sb.home).not.toBe(os.homedir());
    expect(sb.env.SECURITY_PREFLIGHT_HOME).toBe(sb.home);
  });
  it('--dry-run prints the plan and changes nothing; without --yes off a terminal it does not apply either', async () => {
    const r = await cli(['init', '--agent', 'claude,cursor', '--dry-run'], env(), proj);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/update\s+.*settings\.json/);
    expect(r.out).toMatch(/create\s+.*hooks\.json/);
    expect(r.out).toMatch(/"matcher": "Bash\|PowerShell"/);
    expect(r.out).toMatch(/Dry run: nothing changed/);
    expect(fs.readFileSync(claudeUser, 'utf8')).toBe(original);
    expect(fs.existsSync(cursorUser)).toBe(false);
    const r2 = await cli(['init', '--agent', 'claude'], env(), proj);
    expect(r2.out).toMatch(/Nothing changed. No terminal to ask in: run again with --yes to apply/);
    expect(fs.readFileSync(claudeUser, 'utf8')).toBe(original);
  });
  it('apply merges without touching anything else, copies the runtime and backs up the changed file', async () => {
    const r = await cli(['init', '--agent', 'claude,cursor', '--yes'], env(), proj);
    expect(r.code, r.err).toBe(0);
    expect(r.out).toMatch(/Applied: 2 files written/);
    expect(r.out).toMatch(/blocks only new findings/);
    const j = JSON.parse(fs.readFileSync(claudeUser, 'utf8'));
    expect(j.model).toBe('some-model');
    expect(j.permissions).toEqual(USER_SETTINGS.permissions);
    expect(j.hooks.Stop).toEqual(USER_SETTINGS.hooks.Stop);
    expect(j.hooks.PreToolUse[0]).toEqual(USER_SETTINGS.hooks.PreToolUse[0]);
    const ours = j.hooks.PreToolUse.slice(1);
    expect(ours.map((g: any) => g.matcher)).toEqual(['Bash|PowerShell', 'Write|Edit|NotebookEdit']);
    for (const g of [...ours, ...j.hooks.SessionStart])
      for (const h of g.hooks) {
        expect(h.type).toBe('command');
        expect(Array.isArray(h.args)).toBe(true);
        expect(h.args[1]).toBe('claude');
        expect(fs.existsSync(h.args[0])).toBe(true);
        expect(path.isAbsolute(h.args[0])).toBe(true);
        expect(h.if).toBeUndefined();
        expect(isOurs(h)).toBe(true);
      }
    expect(ours[0].hooks[0].timeout).toBe(30);
    expect(ours[1].hooks[0].timeout).toBe(10);
    expect(j.hooks.SessionStart[0].hooks[0].timeout).toBe(10);
    expect(j.hooks.PostToolUse).toBeUndefined();
    const c = JSON.parse(fs.readFileSync(cursorUser, 'utf8'));
    expect(c.version).toBe(1);
    expect(Object.keys(c.hooks).sort()).toEqual(['beforeShellExecution', 'sessionStart']);
    expect(c.hooks.beforeShellExecution[0].command).toMatch(/hook\.mjs" cursor beforeShellExecution$/);
    expect(fs.readdirSync(path.join(sb.data, 'backups')).length).toBe(1);
  });
  it('a second apply changes nothing', async () => {
    const before = [fs.readFileSync(claudeUser, 'utf8'), fs.readFileSync(cursorUser, 'utf8')];
    const r = await cli(['init', '--agent', 'claude,cursor', '--yes'], env(), proj);
    expect(r.out).toMatch(/unchanged .*settings\.json/);
    expect(r.out).toMatch(/Applied: 0 files written/);
    expect([fs.readFileSync(claudeUser, 'utf8'), fs.readFileSync(cursorUser, 'utf8')]).toEqual(before);
  });
  it('doctor passes after init: runtime present, an ordinary command is silent, the hallucinated-package block works', async () => {
    const r = await cli(['doctor', '--json'], env(), proj);
    const j = JSON.parse(r.out);
    expect(j.ok, r.out).toBe(true);
    expect(r.code).toBe(0);
    const names = j.checks.map((c: any) => c.name).join('\n');
    expect(names).toMatch(
      /Claude Code \(user\) self-test: hallucinated-package block \(security-preflight-test-missing\)/,
    );
    expect(names).toMatch(/Cursor \(user\) self-test: ordinary command/);
    expect(j.checks.find((c: any) => /hallucinated-package/.test(c.name)).detail).toMatch(/denied/);
  });
  it('doctor fails with a clear line when the runtime is removed', async () => {
    const rt = path.join(sb.data, 'runtime');
    const keep = path.join(sb.dir, 'runtime-moved');
    fs.renameSync(rt, keep);
    const r = await cli(['doctor', '--no-self-test'], env(), proj);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(
      /FAIL Claude Code \(user\) hooks: runtime missing: .*hook\.mjs .*run `security-preflight init` again/,
    );
    fs.renameSync(keep, rt);
  });
  it('a newer runtime replaces our entries instead of adding more', () => {
    const se: SetupEnv = {
      home: sb.home,
      platform: process.platform,
      vars: { ...sb.env, SECURITY_PREFLIGHT_DATA_DIR: path.join(sb.dir, 'data2') },
      cwd: proj,
      nodePath: process.execPath,
      distDir: dist,
      now: new Date(),
    };
    const plan = planInit({ agents: ['claude'], scope: 'user', gitHooks: false, agentsMd: false }, se);
    applyPlan(plan, se);
    const j = JSON.parse(fs.readFileSync(claudeUser, 'utf8'));
    const ourArgs = j.hooks.PreToolUse.flatMap((g: any) => g.hooks)
      .filter(isOurs)
      .map((h: any) => h.args[0]);
    expect(ourArgs.length).toBe(2);
    expect(ourArgs.every((a: string) => a.includes('data2'))).toBe(true);
  });
  it('uninstall removes exactly what init added: created files are deleted, changed files keep everything else', async () => {
    const r = await cli(['uninstall', '--yes', '--purge'], env(), proj);
    expect(r.code, r.err).toBe(0);
    expect(JSON.parse(fs.readFileSync(claudeUser, 'utf8'))).toEqual(USER_SETTINGS);
    expect(fs.existsSync(cursorUser)).toBe(false);
    expect(fs.existsSync(path.join(sb.data, 'runtime'))).toBe(false);
    expect(fs.existsSync(path.join(sb.data, 'state'))).toBe(false);
    const d = await cli(['doctor', '--no-self-test'], env(), proj);
    expect(d.code).toBe(1);
    expect(d.out).toMatch(/no Security Preflight hooks found/);
  });
});

describe('project scope, git hooks and AGENTS.md', () => {
  const sb = sandbox('setup-proj');
  const proj = path.join(sb.dir, 'proj');
  const se = (): SetupEnv => ({
    home: sb.home,
    platform: process.platform,
    vars: sb.env,
    cwd: proj,
    nodePath: process.execPath,
    distDir: dist,
    now: new Date(),
  });
  beforeAll(async () => {
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}', 'AGENTS.md': '# Notes\n\nKeep this.\n' });
    await git(proj, sb.env, 'init', '-q', '-b', 'main');
  });
  it('--scope project writes .claude/settings.local.json and keeps it out of git; uninstall restores everything', async () => {
    const excludeFile = path.join(proj, '.git', 'info', 'exclude');
    const excludeBefore = fs.existsSync(excludeFile) ? fs.readFileSync(excludeFile, 'utf8') : null;
    const plan = planInit({ agents: ['claude'], scope: 'project', gitHooks: true, agentsMd: true }, se());
    expect(plan.changes.map(c => [path.basename(c.file), c.action])).toEqual([
      ['settings.local.json', 'create'],
      ['exclude', excludeBefore === null ? 'create' : 'update'],
      ['pre-commit', 'create'],
      ['pre-push', 'create'],
      ['AGENTS.md', 'update'],
    ]);
    applyPlan(plan, se());
    expect(fs.existsSync(path.join(proj, '.claude', 'settings.local.json'))).toBe(true);
    expect((await git(proj, sb.env, 'check-ignore', '-q', '.claude/settings.local.json')).code).toBe(0);
    const hook = fs.readFileSync(path.join(proj, '.git', 'hooks', 'pre-push'), 'utf8');
    expect(hook).toMatch(/^#!\/bin\/sh\n# security-preflight hook/);
    expect(hook).toMatch(/hook\.mjs" git pre-push "\$@"/);
    expect(fs.readFileSync(path.join(proj, 'AGENTS.md'), 'utf8')).toMatch(
      /Keep this\.[\s\S]*security-preflight:start[\s\S]*security-preflight:end/,
    );
    // again: nothing to do
    expect(
      planInit({ agents: ['claude'], scope: 'project', gitHooks: true, agentsMd: true }, se()).changes.every(
        c => c.action === 'unchanged',
      ),
    ).toBe(true);
    applyUninstall(planUninstall(se(), 'project'), se(), false);
    expect(fs.existsSync(path.join(proj, '.claude', 'settings.local.json'))).toBe(false);
    expect(fs.existsSync(path.join(proj, '.git', 'hooks', 'pre-push'))).toBe(false);
    expect(fs.readFileSync(path.join(proj, 'AGENTS.md'), 'utf8')).toBe('# Notes\n\nKeep this.\n');
    if (excludeBefore === null) expect(fs.existsSync(excludeFile)).toBe(false);
    else expect(fs.readFileSync(excludeFile, 'utf8').trim()).toBe(excludeBefore.trim());
  });
  it('a git hook that is not ours is never overwritten, and hook managers get a snippet instead', async () => {
    writeFiles(proj, { '.git/hooks/pre-commit': '#!/bin/sh\necho mine\n' });
    const plan = planInit({ agents: [], scope: 'project', gitHooks: true, agentsMd: false }, se());
    const pc = plan.changes.find(c => c.file.endsWith('pre-commit'))!;
    expect(pc.action).toBe('print');
    expect(pc.note).toMatch(/not ours; not changed/);
    applyPlan(plan, se());
    expect(fs.readFileSync(path.join(proj, '.git', 'hooks', 'pre-commit'), 'utf8')).toBe('#!/bin/sh\necho mine\n');
    fs.mkdirSync(path.join(proj, '.husky'), { recursive: true });
    const p2 = planInit({ agents: [], scope: 'project', gitHooks: true, agentsMd: false }, se());
    expect(p2.changes.length).toBe(1);
    expect(p2.changes[0].action).toBe('print');
    expect(p2.changes[0].note).toMatch(/husky; not edited/);
  });
  it('a settings file that is not valid JSON is never rewritten', () => {
    writeFiles(proj, { '.claude/settings.local.json': '{ broken' });
    const plan = planInit({ agents: ['claude'], scope: 'project', gitHooks: false, agentsMd: false }, se());
    expect(plan.changes[0].action).toBe('print');
    applyPlan(plan, se());
    expect(fs.readFileSync(path.join(proj, '.claude', 'settings.local.json'), 'utf8')).toBe('{ broken');
  });
});
