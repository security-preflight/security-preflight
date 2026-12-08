// A verdict per project (deploy units) and the scope of each finding.
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import Ajv2020 from 'ajv/dist/2020';
import { FIXTURES, scanFixtureWithDeps, NOW } from './support/fixtures';
import { formatText, formatMarkdown, formatSarif } from '../packages/core/src/report/format';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import schema from '../schemas/report.v1.json';

const UNITS = path.join(FIXTURES, 'projects', 'deploy-units');

describe('deploy units', () => {
  it('a production advisory in the mobile lockfile changes the mobile verdict, not the Worker verdict', async () => {
    const { report } = await scanFixtureWithDeps(UNITS);
    const dep = report.findings.filter(f => f.rule === 'DEP003');
    expect(dep.length).toBeGreaterThan(0);
    for (const f of dep) {
      expect(f.project).toBe('mobile');
      expect(f.scope).toBe('project');
    }
    const worker = report.projects.find(p => p.root === 'worker')!;
    const mobile = report.projects.find(p => p.root === 'mobile')!;
    expect(worker.verdict).toBe('GO');
    expect(mobile.verdict).toBe('NO-GO');
    expect(mobile.packs).toEqual(['deps']);
    expect(report.verdict).toBe('NO-GO'); // the top level stays the worst of all projects
  });
  it('scan --project judges one project plus repo-scope findings', async () => {
    const w = await scanFixtureWithDeps(UNITS, { project: 'worker' });
    expect(w.report.verdict).toBe('GO');
    expect(w.report.findings.filter(f => f.rule === 'DEP003')).toEqual([]);
    const m = await scanFixtureWithDeps(UNITS, { project: 'mobile/' });
    expect(m.report.verdict).toBe('NO-GO');
  });
  it('secrets in files are repo scope and count in every project verdict', () => {
    const key = ['sk', 'live', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('_');
    const src = new MemorySource(
      {
        'worker/wrangler.jsonc': JSON.stringify({ name: 'w', main: 'src/index.ts', compatibility_date: '2026-06-01' }),
        'worker/src/index.ts': 'export default { fetch() { return new Response("ok") } }\n',
        'mobile/package.json': '{"name":"m","version":"1.0.0"}\n',
        'mobile/src/config.ts': `export const stripeKey = '${key}'\n`,
      },
      'repo-scope',
    );
    const { report } = scan(src, { now: NOW, config: null });
    const sec = report.findings.find(f => f.rule === 'SEC001')!;
    expect(sec.scope).toBe('repo');
    expect(report.projects.find(p => p.root === 'worker')!.verdict).toBe('NO-GO');
    expect(JSON.stringify(report)).not.toContain(key);
  });
  it('the report validates and every format carries projects', async () => {
    const { report } = await scanFixtureWithDeps(UNITS);
    const ajv = new Ajv2020({ allErrors: true, strict: false });
    const ok = ajv.validate(schema, report);
    expect(ok, JSON.stringify(ajv.errors)).toBe(true);
    const text = formatText(report);
    expect(text).toMatch(/^Projects$/m);
    expect(text).toMatch(/- mobile \(mobile\): NO-GO/);
    expect(text).toMatch(/- worker \(units-worker\): GO/);
    expect(formatMarkdown(report)).toMatch(/project mobile/);
    expect(JSON.parse(formatSarif(report)).runs[0].results.some((r: any) => r.properties.project === 'mobile')).toBe(
      true,
    );
  });
});
