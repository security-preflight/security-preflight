// An agent cannot switch the gate off unseen: the built hook, through the Claude Code adapter, in a temporary home.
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
import { PRODUCT } from '../packages/core/src/product';
import { judgeSettingsWrite } from '../packages/core/src/gate/weaken';

let run: ReturnType<typeof hookRunner>;
let cli: ReturnType<typeof cliRunner>;
beforeAll(async () => {
  const dist = await buildBundle();
  run = hookRunner(dist);
  cli = cliRunner(dist);
}, 120000);

describe('switching the gate off (Claude Code adapter)', () => {
  const sb = sandbox('weaken');
  const proj = path.join(sb.dir, 'proj');
  const other = path.join(sb.dir, 'other');
  const userSettings = path.join(sb.home, '.claude', 'settings.json');
  const env = { ...sb.env, SECURITY_PREFLIGHT_OFFLINE: '1' };
  let installed = '';
  beforeAll(async () => {
    writeFiles(sb.home, {
      '.claude/settings.json': JSON.stringify({ model: 'a', permissions: { allow: [] } }, null, 2) + '\n',
    });
    writeFiles(proj, { 'package.json': '{"name":"p","version":"1.0.0"}' });
    writeFiles(other, {
      'package.json': '{"name":"o","version":"1.0.0"}',
      '.claude/settings.json': '{ "model": "x" }\n',
    });
    await git(proj, env, 'init', '-q', '-b', 'main');
    const r = await cli(['init', '--agent', 'claude', '--yes', '--no-first-scan'], env, proj);
    expect(r.code, r.err).toBe(0);
    installed = fs.readFileSync(userSettings, 'utf8');
    expect(installed).toMatch(/hook\.mjs/);
  }, 60000);

  // Each case asks in default mode and is denied in dontAsk, where nobody can be asked (and nothing claims they were).
  async function asksOrDenies(input: (mode: string) => object, what: RegExp) {
    const a = claudeAnswer((await run(['claude'], input('default'), env)).out);
    expect(a.decision).toBe('ask');
    expect(a.reason).toMatch(what);
    expect(a.context).toMatch(/The developer was asked to approve\./);
    const d = claudeAnswer((await run(['claude'], input('dontAsk'), env)).out);
    expect(d.decision).toBe('deny');
    expect(d.reason).toMatch(/cannot ask \(dontAsk\)/);
    expect(d.reason).not.toMatch(/was asked/);
  }
  const shell = (command: string, cwd: string) => (mode: string) =>
    claudeShell(command, cwd, { permission_mode: mode });

  it('asks before uninstall and ack, in any spelling of the CLI', async () => {
    await asksOrDenies(shell('npx security-preflight uninstall --yes', proj), /remove the security hooks/);
    await asksOrDenies(shell('security-preflight ack', proj), /approves dismissals in your name/);
    expect((await run(['claude'], claudeShell('security-preflight uninstall --dry-run', proj), env)).out).toBe('');
  });
  it('asks before a switch-off variable is made permanent: setx, SetEnvironmentVariable for the user, a shell profile', async () => {
    await asksOrDenies(shell('setx SECURITY_PREFLIGHT_GATE off', proj), /SECURITY_PREFLIGHT_GATE/);
    await asksOrDenies(
      m =>
        claudeShell("[Environment]::SetEnvironmentVariable('SECURITY_PREFLIGHT_OFFLINE', '1', 'User')", proj, {
          permission_mode: m,
          tool_name: 'PowerShell',
        }),
      /SECURITY_PREFLIGHT_OFFLINE/,
    );
    await asksOrDenies(shell("echo 'export SECURITY_PREFLIGHT_GATE_INSTALL=off' >> ~/.bashrc", proj), /permanent/);
    // one command, one shell: silent
    for (const c of [
      'SECURITY_PREFLIGHT_GATE=off security-preflight scan',
      'export SECURITY_PREFLIGHT_OFFLINE=1',
      '$env:SECURITY_PREFLIGHT_GATE = "off"',
    ])
      expect((await run(['claude'], claudeShell(c, proj), env)).out, c).toBe('');
  });
  it('asks before a command deletes, moves or rewrites a file that holds the hooks, or the data folder', async () => {
    await asksOrDenies(shell('rm ~/.claude/settings.json', proj), /holds the security hooks/);
    await asksOrDenies(
      shell(`sed -i 's/hook//' "${userSettings.replace(/\\/g, '/')}"`, proj),
      /holds the security hooks/,
    );
    await asksOrDenies(
      shell(`rm -rf "${path.join(sb.data, 'runtime').replace(/\\/g, '/')}"`, proj),
      /holds the security hooks|data folder/,
    );
    // a settings file with none of our entries, reading ours, ordinary deletions: silent
    for (const c of [
      'rm .claude/settings.json',
      'cat ~/.claude/settings.json',
      'cp ~/.claude/settings.json backup.json',
      'rm -rf node_modules',
    ]) {
      expect((await run(['claude'], claudeShell(c, other), env)).out, c).toBe('');
    }
  });
  it('asks before a Write or Edit removes the hook entries or adds a switch-off variable to a settings env block', async () => {
    await asksOrDenies(
      m => claudeWrite(userSettings, '{ "model": "a" }\n', proj, { permission_mode: m }),
      /without Security Preflight's hook entries/,
    );
    const line = installed.split('\n').find(l => /hook\.mjs/.test(l))!;
    await asksOrDenies(
      m => claudeEdit(userSettings, line, '', proj, { permission_mode: m }),
      /removes Security Preflight's hook entry/,
    );
    await asksOrDenies(
      m =>
        claudeEdit(
          path.join(other, '.claude', 'settings.json'),
          '"model": "x"',
          '"model": "x", "env": { "SECURITY_PREFLIGHT_GATE": "off" }',
          other,
          { permission_mode: m },
        ),
      /SECURITY_PREFLIGHT_GATE/,
    );
    await asksOrDenies(
      m => claudeWrite(path.join(sb.data, 'installed.json'), '{}', proj, { permission_mode: m }),
      /own data folder/,
    );
  });
  it('stays silent on an edit to another key of a settings file, and on an unrelated settings file', async () => {
    expect((await run(['claude'], claudeEdit(userSettings, '"model": "a"', '"model": "b"', proj), env)).out).toBe('');
    const j = JSON.parse(installed);
    j.model = 'b';
    expect((await run(['claude'], claudeWrite(userSettings, JSON.stringify(j, null, 2), proj), env)).out).toBe('');
    expect(
      (
        await run(
          ['claude'],
          claudeWrite(
            path.join(other, '.claude', 'settings.json'),
            '{ "model": "y", "permissions": { "allow": ["Bash(ls)"] } }',
            other,
          ),
          env,
        )
      ).out,
    ).toBe('');
    const fresh = path.join(sb.dir, 'fresh');
    writeFiles(fresh, { 'package.json': '{}' });
    expect(
      (
        await run(
          ['claude'],
          claudeWrite(path.join(fresh, '.claude', 'settings.json'), '{ "hooks": { "PreToolUse": [] } }', fresh),
          env,
        )
      ).out,
    ).toBe('');
  });
});

describe('settings write judgement', () => {
  it('compares the hook entries on disk with the new text, and looks for switch-off variables', () => {
    const disk = `{ "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "node", "args": ["/d/runtime/0.1.0-abc/hook.mjs", "claude"] }] }] } }`;
    expect(judgeSettingsWrite({ shown: 's', kind: 'claude', texts: ['not json'], whole: true, disk })).toMatch(
      /without/,
    );
    expect(
      judgeSettingsWrite({
        shown: 's',
        kind: 'claude',
        texts: [disk.replace('{ "hooks"', '{ "model": "z", "hooks"')],
        whole: true,
        disk,
      }),
    ).toBeNull();
    expect(
      judgeSettingsWrite({
        shown: 's',
        kind: 'claude',
        texts: ['{ "env": { "SECURITY_PREFLIGHT_DATA_DIR": "/tmp" } }'],
        whole: true,
        disk: '{}',
      }),
    ).toMatch(/SECURITY_PREFLIGHT_DATA_DIR/);
    expect(
      judgeSettingsWrite({
        shown: 's',
        kind: 'claude',
        texts: ['{ "env": { "OTHER": "1" } }'],
        whole: true,
        disk: '{}',
      }),
    ).toBeNull();
    expect(
      judgeSettingsWrite({
        shown: 'h',
        kind: 'githook',
        texts: ['#!/bin/sh\necho mine\n'],
        whole: true,
        disk: `#!/bin/sh\n# ${PRODUCT.name} hook\nnode "/d/runtime/0.1.0-abc/hook.mjs" git pre-push\n`,
      }),
    ).toMatch(/without/);
  });
});
