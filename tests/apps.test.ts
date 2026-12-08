// The three sample apps, schema validation, and finding-id stability.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import Ajv2020 from 'ajv/dist/2020';
import { FIXTURES, ROOT, NOW, loadFixture, scanFixture } from './support/fixtures';
import { scan } from '../packages/core/src/engine';
import { MemorySource } from '../packages/core/src/project/source';

const app = (n: string) => path.join(FIXTURES, 'apps', n);
const schema = JSON.parse(fs.readFileSync(path.join(ROOT, 'schemas/report.v1.json'), 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
const validate = ajv.compile(schema);

function rulesOf(findings: Array<{ rule: string; status: string }>, status?: string) {
  return new Set(findings.filter(f => !status || f.status === status).map(f => f.rule));
}

describe('cf-hono-vuln', () => {
  const { report } = scanFixture(app('cf-hono-vuln'));
  it('is NO-GO with the planted problems', () => {
    expect(report.verdict).toBe('NO-GO');
    const confirmed = rulesOf(report.findings, 'confirmed');
    for (const r of ['SEC001', 'CF001', 'CF003', 'INJ001', 'PAY001', 'AUTH009', 'WEB001', 'CF002'])
      expect(confirmed.has(r), r).toBe(true);
    const any = rulesOf(report.findings);
    for (const r of ['AUTH001', 'AUTH002', 'AUTH008', 'COST001', 'COST002']) expect(any.has(r), r).toBe(true);
  });
  it('maps admin routes behind the X-User-ID check as public', () => {
    const { routes } = scanFixture(app('cf-hono-vuln'), { surfaceFull: true });
    const del = routes.find(r => r.method === 'DELETE' && r.path === '/api/admin/bookings/:id')!;
    expect(del.guard.status).toBe('found');
    expect(del.guard.identity_source).toBe('client_header');
    const rev = routes.find(r => r.path === '/api/admin/reports/revenue')!;
    expect(rev.guard.status).toBe('none_found');
  });
  it('validates against the report schema', () => {
    expect(validate(report), JSON.stringify(validate.errors?.slice(0, 3))).toBe(true);
  });
});

describe('cf-raw-vuln (one fetch handler)', () => {
  const { report, routes } = scanFixture(app('cf-raw-vuln'));
  it('extracts routes from if chains, switch, startsWith and a nested dispatcher', () => {
    const ids = routes.map(r => `${r.method} ${r.path}`);
    for (const id of [
      'GET /api/rooms',
      'POST /api/bookings',
      'POST /api/webhooks/stripe',
      'POST /api/tasks/reset-demo',
      'GET /api/admin/bookings',
      'DELETE /api/admin/bookings/:p1',
      'PUT /api/rooms/:p1/photo',
    ])
      expect(ids, id).toContain(id);
    const stats = routes.find(r => r.path === '/api/admin/stats')!;
    expect(stats.guard.status).toBe('none_found');
    const list = routes.find(r => r.path === '/api/admin/bookings')!;
    expect(list.guard.identity_source).toBe('client_header');
  });
  it('finds the planted problems', () => {
    expect(report.verdict).toBe('NO-GO');
    const any = rulesOf(report.findings);
    for (const r of [
      'SEC005',
      'AUTH001',
      'CF001',
      'INJ001',
      'PAY001',
      'AUTH002',
      'AUTH008',
      'CF005',
      'COST001',
      'COST002',
      'CF013',
    ])
      expect(any.has(r), r).toBe(true);
  });
  it('validates against the report schema', () => {
    expect(validate(report)).toBe(true);
  });
});

describe('cf-clean', () => {
  const { report } = scanFixture(app('cf-clean'));
  it('has zero confirmed findings and at most three needs_review', () => {
    const active = report.findings.filter(f => !f.suppressed);
    expect(active.filter(f => f.status === 'confirmed').map(f => f.rule + ' ' + f.title)).toEqual([]);
    expect(active.filter(f => f.status === 'needs_review').length).toBeLessThanOrEqual(3);
    expect(report.verdict).not.toBe('NO-GO');
  });
  it('maps admin routes as admin only', () => {
    const { routes } = scanFixture(app('cf-clean'));
    const del = routes.find(r => r.method === 'DELETE' && r.path === '/api/admin/bookings/:id')!;
    expect(del.guard.status).toBe('found');
    expect(del.guard.identity_source).toBe('verified_token');
  });
  it('validates against the report schema', () => {
    expect(validate(report)).toBe(true);
  });
});

describe('finding ids', () => {
  it('are the same across two runs', () => {
    const a = scanFixture(app('cf-hono-vuln')).report.findings.map(f => f.id);
    const b = scanFixture(app('cf-hono-vuln')).report.findings.map(f => f.id);
    expect(a).toEqual(b);
    expect(new Set(a).size).toBe(a.length);
  });
  it('survive a line shift in an unrelated part of the file', () => {
    const l = loadFixture(app('cf-hono-vuln'));
    const before = scan(l.source, { now: NOW, config: null }).report.findings;
    const files = { ...l.files };
    files['src/index.ts'] = '// a comment\n// another comment\n\n' + files['src/index.ts'];
    files['src/admin.ts'] = files['src/admin.ts'].replace(
      "import { Hono } from 'hono'\n",
      "import { Hono } from 'hono'\n\n\n// spacer\n",
    );
    const after = scan(new MemorySource(files, 'shifted'), { now: NOW, config: null }).report.findings;
    const key = (f: any) => `${f.rule}|${f.location.file}|${f.title}`;
    const mapBefore = new Map(before.map(f => [key(f), f]));
    let compared = 0;
    for (const f of after) {
      const b = mapBefore.get(key(f));
      if (!b) continue;
      compared++;
      expect(f.id, key(f)).toBe(b.id);
      if (f.location.file === 'src/index.ts') expect(f.location.startLine).not.toBe(b.location.startLine);
    }
    expect(compared).toBeGreaterThan(8);
  });
});
