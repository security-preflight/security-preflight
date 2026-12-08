// Review findings: blocking reviews and the verdict, and AUTH011 (a device id used as identity).
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { FIXTURES, NOW, DEFAULT_WRANGLER, scanFixture } from './support/fixtures';

const hono = (b: string) => `import { Hono } from 'hono'
const app = new Hono()
${b}
export default app
`;
const src = (files: Record<string, string>) =>
  new MemorySource({ 'wrangler.jsonc': DEFAULT_WRANGLER('src/index.ts'), ...files }, 'reviews');

describe('blocking reviews', () => {
  const files = {
    'src/index.ts': hono(
      `app.delete('/api/admin/users/:id', async (c) => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run(); return c.json({}) })`,
    ),
  };
  it('a project whose only high findings are blocking reviews is NO-GO', () => {
    const { report } = scan(src(files), { now: NOW, config: null });
    const high = report.findings.filter(f => f.severity === 'high' || f.severity === 'critical');
    expect(high.length).toBeGreaterThan(0);
    expect(high.every(f => f.status === 'needs_review' && f.blocking)).toBe(true);
    expect(report.verdict).toBe('NO-GO');
    expect(report.summary.blocking_review).toBe(high.length);
  });
  it('is GO or REVIEW once each blocking review is dismissed with a reason and the code hash', () => {
    const first = scan(src(files), { now: NOW, config: null }).report;
    const ignore = first.findings
      .filter(f => f.blocking)
      .map(f => ({
        finding: f.id,
        reason: 'protected by a Cloudflare Access policy on /api/admin/*',
        code: f.code_hash,
      }));
    const after = scan(src(files), { now: NOW, config: { ignore } }).report;
    expect(['GO', 'REVIEW']).toContain(after.verdict);
    const changed = {
      'src/index.ts': files['src/index.ts'].replace(
        'DELETE FROM users WHERE id = ?',
        'DELETE FROM users WHERE id = ? AND tenant = 1',
      ),
    };
    const again = scan(src(changed), { now: NOW, config: { ignore } }).report;
    expect(again.verdict).toBe('NO-GO');
    expect(again.findings.some(f => f.dismissal_outdated)).toBe(true);
  });
  it('an unclear guard is never blocking', () => {
    const r = scan(
      src({
        'src/index.ts':
          hono(`async function gate(c, next) { if (await skip(c.req.path)) return next(); const s = await getSession(c); if (!s) return c.json({}, 401); await next() }
app.use('/api/*', gate)
app.delete('/api/admin/users/:id', async (c) => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(1).run(); return c.json({}) })`),
      }),
      { now: NOW, config: null },
    ).report;
    expect(r.findings.filter(f => f.blocking)).toEqual([]);
  });
});

describe('AUTH011: a device id used as identity', () => {
  it('reports the header read in a helper and the body field', () => {
    const { all } = scanFixture(path.join(FIXTURES, 'rules', 'AUTH011', 'bad'), { only: ['AUTH011'] });
    expect(all.map(f => f.title).join('\n')).toMatch(/x-shop-device header/);
    expect(all.map(f => f.title).join('\n')).toMatch(/deviceId field/);
    expect(all.every(f => f.status === 'needs_review' && f.severity === 'medium' && !f.blocking)).toBe(true);
  });
});
