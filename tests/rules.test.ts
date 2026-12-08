// Every rule: docs entry, a bad fixture that triggers it, a good fixture that does not.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ALL_RULES } from '../packages/core/src/packs/index';
import { RULE_REPORTS } from '../packages/core/src/packs/reports';
import { FIXTURES, scanFixture, scanFixtureWithDeps } from './support/fixtures';

describe('rule catalogue', () => {
  it('has unique ids and complete docs', () => {
    const ids = new Set<string>();
    for (const r of ALL_RULES) {
      expect(ids.has(r.id), r.id).toBe(false);
      ids.add(r.id);
      for (const k of ['why', 'fix', 'verify', 'bad', 'good'] as const)
        expect(r.docs[k].length, `${r.id}.${k}`).toBeGreaterThan(5);
      if (r.experimental) expect(r.note, `${r.id} experimental note`).toBeTruthy();
    }
  });
});

describe('rule pages print only squat-proof package names', () => {
  it('every package a rule page names exists, is a built-in test name, or is held by the registry', async () => {
    const popular = (await import('../packages/core/src/deps/data/popular.json')).default as {
      npm: string[];
      pypi: string[];
    };
    const exists = new Set([...popular.npm, ...popular.pypi].map(n => n.toLowerCase()));
    const allowed = new Map<string, string>([
      ['security-preflight-test-missing', 'built-in test name'],
      ['security-preflight-test-malware', 'built-in test name'],
      ['crossenv', 'held by npm security-holder (0.0.2-security) since the 2017 incident'],
      ['@semgrep/mcp', 'the @semgrep scope belongs to Semgrep: nobody else can publish under it'],
    ]);
    const JSON_KEYS = new Set([
      'dependencies',
      'devdependencies',
      'peerdependencies',
      'optionaldependencies',
      'scripts',
      'name',
      'version',
      'main',
      'type',
      'private',
      'workspaces',
      'packagemanager',
      'engines',
      'overrides',
      'resolutions',
    ]);
    const named: Array<[string, string]> = [];
    for (const r of ALL_RULES) {
      const text = [r.docs.why, r.docs.fix, r.docs.verify, r.docs.bad, r.docs.good, ...(r.docs.steps ?? [])].join('\n');
      if (r.pack === 'deps')
        for (const m of text.matchAll(/"(@?[a-z0-9][\w./-]*)"\s*:\s*"/gi))
          if (!JSON_KEYS.has(m[1].toLowerCase())) named.push([r.id, m[1]]);
      for (const m of text.matchAll(
        /(?:npm (?:install|i|add)|pnpm add|yarn add|bun add|pip install|npx|uvx|pipx run)\s+(?:-\S+\s+)*([@a-z0-9][\w.\-/]*)/gi,
      ))
        named.push([r.id, m[1].replace(/@[^@/]*$/, '')]);
      for (const m of text.matchAll(/^\s*([a-z0-9][\w.-]*)==/gim)) named.push([r.id, m[1]]);
    }
    const bad = named.filter(
      ([, n]) => !exists.has(n.toLowerCase()) && !allowed.has(n.toLowerCase()) && !/[<>]/.test(n),
    );
    expect(bad).toEqual([]);
    expect(named.length).toBeGreaterThan(8);
  });
});

describe.each(ALL_RULES.map(r => [r.id, r] as const))('%s', (id, rule) => {
  // DEP rules read registry data: served from the fixture's registry.json and recorded responses, never the network
  const run = async (d: string) =>
    rule.pack === 'deps' ? (await scanFixtureWithDeps(d, { only: [id] })).all : scanFixture(d, { only: [id] }).all;
  const dir = path.join(FIXTURES, 'rules', id);
  it('has bad and good fixtures', () => {
    expect(fs.existsSync(path.join(dir, 'bad'))).toBe(true);
    expect(fs.existsSync(path.join(dir, 'good'))).toBe(true);
  });
  it('fires on the bad fixture, with the statuses explain --json declares', async () => {
    const all = await run(path.join(dir, 'bad'));
    expect(all.filter(f => f.rule === id).length, JSON.stringify(all.map(f => [f.rule, f.title]))).toBeGreaterThan(0);
    const declared = RULE_REPORTS[id];
    expect(declared, `${id} has a reports entry`).toBeTruthy();
    for (const f of all.filter(x => x.rule === id)) {
      if (declared === 'confirmed') expect(f.status, `${id} ${f.title}`).toBe('confirmed');
      if (declared === 'review') expect(f.status, `${id} ${f.title}`).toBe('needs_review');
    }
  });
  it('stays quiet on the good fixture', async () => {
    const all = await run(path.join(dir, 'good'));
    expect(
      all.filter(f => f.rule === id).map(f => `${f.title} @ ${f.location.file}:${f.location.startLine} ${f.evidence}`),
    ).toEqual([]);
  });
});
