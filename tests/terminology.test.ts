// The words the tool uses wherever it speaks: help, rule pages, explain, every message string, the shipped documents.
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { buildBundle, sandbox, cliRunner } from './support/hooks';
import { ROOT } from './support/fixtures';

const FORBIDDEN =
  /made-up|invented name|look-?alike|bad package|key in the code|route with no login|\bholes?\b|\bproblems?\b|what was already there|\bstopped\b|the person\b|published yesterday|[a-z]\((?:s|es|ies)\)/i;
const LONG_AGO = '2019-01-01T00:00:00Z';

let cli: ReturnType<typeof cliRunner>;
beforeAll(async () => {
  cli = cliRunner(await buildBundle());
}, 120000);

describe('terminology', () => {
  it('help text gives every option a line and uses the standard terms', async () => {
    const r = await cli(['--help'], sandbox('help').env, ROOT);
    expect(r.out).toMatch(/--no-first-scan\s+skip the first check/);
    expect(r.out.split('\n').filter(l => FORBIDDEN.test(l))).toEqual([]);
  });
  it('rule titles, rule pages and explain use the standard terms', async () => {
    const { ALL_RULES } = await import('../packages/core/src/packs/index');
    const { ruleMarkdown } = await import('../packages/cli/src/commands/rules');
    const bad: string[] = [];
    for (const r of ALL_RULES)
      for (const l of [r.title, ...ruleMarkdown(r.id).split('\n')]) if (FORBIDDEN.test(l)) bad.push(`${r.id}: ${l}`);
    expect(bad).toEqual([]);
    const j = JSON.parse((await cli(['explain', 'DEP001', '--json'], sandbox('explain').env, ROOT)).out);
    expect(j.reports).toBe('confirmed');
    expect(JSON.parse((await cli(['explain', 'AUTH001', '--json'], sandbox('explain').env, ROOT)).out).reports).toBe(
      'review',
    );
  });
  it('every string the gate, the judgement, the report and the CLI write uses the standard terms', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.name.endsWith('.ts')) files.push(p);
      }
    };
    walk(path.join(ROOT, 'packages', 'core', 'src'));
    walk(path.join(ROOT, 'packages', 'cli', 'src'));
    const bad: string[] = [];
    for (const f of files) {
      const code = fs
        .readFileSync(f, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .split('\n')
        .filter(l => !/^\s*(\/\/|import )/.test(l))
        .map(l => l.replace(/\s\/\/ .*$/, ''))
        .join('\n');
      for (const m of code.matchAll(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g))
        if (FORBIDDEN.test(m[0])) bad.push(`${path.relative(ROOT, f)}: ${m[0].slice(0, 120)}`);
    }
    expect(bad).toEqual([]);
  });
  it('the shipped documents use the standard terms', () => {
    for (const f of ['packages/cli/README.md', 'packages/cli/CHANGELOG.md', 'docs/hook-contract.md']) {
      const lines = fs
        .readFileSync(path.join(ROOT, f), 'utf8')
        .split('\n')
        .filter(l => FORBIDDEN.test(l));
      expect(lines, f).toEqual([]);
    }
  });
  it('writes real plurals, and DEP001 calls a missing name a likely hallucinated package', async () => {
    const { judgeDecl } = await import('../packages/core/src/deps/judge');
    const d = {
      ecosystem: 'npm',
      name: 'sp-x',
      spec: '*',
      version: null,
      direct: true,
      dev: false,
      kind: 'registry',
      file: 'package.json',
      line: 1,
      privateRegistry: null,
      mixedRegistry: null,
    } as any;
    const data: any = {
      inventory: { manifests: [], decls: [d], issues: [] },
      facts: { 'npm:sp-x': { ecosystem: 'npm', name: 'sp-x', status: 'missing' } },
      advisories: {},
      report: {},
    };
    const h = judgeDecl(d, data, new Date())[0];
    expect(h.reason).toMatch(
      /^likely a hallucinated package name\. An attacker can register it and run code at install \(slopsquatting\)/,
    );
    const one = {
      ...data,
      facts: {
        'npm:sp-x': {
          ecosystem: 'npm',
          name: 'sp-x',
          status: 'found',
          latest: '1.0.0',
          created: LONG_AGO,
          weeklyDownloads: 50_000,
          versions: { '1.0.0': { published: new Date(Date.now() - 3600_000 * 1.5).toISOString() } },
        },
      },
    };
    const dep4 = judgeDecl(d, one, new Date()).find(x => x.rule === 'DEP004')!;
    expect(dep4.title).toBe('sp-x@1.0.0 was published 1 hour ago');
    expect(dep4.reason).toMatch(/release cooldown/);
    expect(dep4.reason).not.toMatch(/hijack/i);
  });
});
