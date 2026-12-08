// The CLI: formats, exit codes, suppression, baseline, resolve.
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { build } from 'esbuild';
import { ROOT, FIXTURES, loadFixture } from './support/fixtures';
import { PRODUCT } from '../packages/core/src/product';
import { fingerprintDefine } from '../scripts/fingerprint.mjs';

let cli = '';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sp-cli-'));

function materialise(fixture: string, name: string): string {
  const dir = path.join(tmp, name);
  const { files } = loadFixture(fixture);
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return dir;
}
// no network in tests, and a cache folder of our own (never the user's)
const ENV = { ...process.env, SECURITY_PREFLIGHT_OFFLINE: '1', SECURITY_PREFLIGHT_CACHE_DIR: path.join(tmp, 'cache') };
function run(args: string[], cwd = ROOT, env: NodeJS.ProcessEnv = ENV) {
  const r = spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', env });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

beforeAll(async () => {
  cli = path.join(tmp, 'cli.mjs');
  await build({
    entryPoints: [path.join(ROOT, 'packages/cli/src/index.ts')],
    bundle: true,
    platform: 'node',
    format: 'esm',
    outfile: cli,
    logLevel: 'error',
    define: fingerprintDefine(ROOT),
    banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
  });
}, 60000);

describe('cli', () => {
  it('prints JSON when piped and exits 1 on NO-GO', () => {
    const dir = materialise(path.join(FIXTURES, 'apps', 'cf-hono-vuln'), 'vuln');
    const r = run(['scan', dir]);
    expect(r.code).toBe(1);
    const rep = JSON.parse(r.out);
    expect(rep.schema).toBe(PRODUCT.schemaId);
    expect(rep.verdict).toBe('NO-GO');
  });
  it('exits 0 on the clean app, and text stays under 60 lines', () => {
    const dir = materialise(path.join(FIXTURES, 'apps', 'cf-clean'), 'clean');
    const r = run(['scan', dir, '--format', 'text']);
    expect(r.code).toBe(0);
    expect(r.out.split('\n').length).toBeLessThan(60);
    expect(r.out).not.toMatch(/\u001b\[/);
  });
  it('text output of a noisy app stays under 60 lines', () => {
    const dir = path.join(tmp, 'vuln');
    const r = run(['scan', dir, '--format', 'text']);
    expect(r.out.split('\n').length).toBeLessThan(60);
  });
  it('exits 2 on a bad path or a bad flag', () => {
    expect(run(['scan', path.join(tmp, 'does-not-exist')]).code).toBe(2);
    expect(run(['scan', '.', '--fail-on', 'nope']).code).toBe(2);
    expect(run(['bogus']).code).toBe(2);
  });
  it('--strict changes the exit code of a REVIEW verdict', () => {
    // AUTH010 reports a review that does not block, so the verdict is REVIEW
    const dir = materialise(path.join(FIXTURES, 'rules', 'AUTH010', 'bad'), 'review-only');
    const plain = run(['scan', dir, '--only', 'AUTH010']);
    expect(JSON.parse(plain.out).verdict).toBe('REVIEW');
    expect(plain.code).toBe(0);
    expect(run(['scan', dir, '--only', 'AUTH010', '--strict']).code).toBe(1);
  });
  it('a blocking review is NO-GO until dismissed with a reason, and reopens when its code changes', () => {
    const dir = materialise(path.join(FIXTURES, 'rules', 'AUTH002', 'bad'), 'blocking');
    const first = run(['scan', dir]);
    const rep = JSON.parse(first.out);
    expect(rep.verdict).toBe('NO-GO');
    expect(first.code).toBe(1);
    const high = rep.findings.filter((f: any) => !f.suppressed && (f.severity === 'high' || f.severity === 'critical'));
    expect(high.length).toBeGreaterThan(0);
    expect(high.every((f: any) => f.status === 'needs_review' && f.blocking === true)).toBe(true);
    expect(rep.summary.blocking_review).toBe(high.length);
    expect(rep.next_steps[0]).toMatch(/blocking review/);
    expect(run(['scan', dir, '--format', 'text']).out).toContain('BLOCKING');
    expect(run(['scan', dir, '--format', 'md']).out).toContain('**blocking**');
    expect(
      JSON.parse(run(['scan', dir, '--format', 'sarif']).out).runs[0].results.some(
        (r: any) => r.properties.blocking === true,
      ),
    ).toBe(true);
    // a blocking review needs a real reason
    expect(run(['resolve', high[0].id, '--dismiss', 'ok', dir]).code).toBe(2);
    for (const f of high)
      expect(
        run(['resolve', f.id, '--dismiss', 'protected by a Cloudflare Access policy on /api/admin/*', dir]).code,
      ).toBe(0);
    const after = JSON.parse(run(['scan', dir]).out);
    expect(['GO', 'REVIEW']).toContain(after.verdict);
    expect(after.summary.blocking_review).toBe(0);
    // change the handler: the dismissal lapses and the question comes back
    const file = path.join(dir, 'src/index.ts');
    fs.writeFileSync(
      file,
      fs
        .readFileSync(file, 'utf8')
        .replace('DELETE FROM users WHERE id = ?', 'DELETE FROM users WHERE id = ? AND 1 = 1'),
    );
    const again = JSON.parse(run(['scan', dir]).out);
    expect(again.verdict).toBe('NO-GO');
    expect(again.findings.find((f: any) => f.id === high[0].id).dismissal_outdated.reason).toMatch(/Access/);
  });
  it('writes and uses a baseline', () => {
    const dir = materialise(path.join(FIXTURES, 'apps', 'cf-hono-vuln'), 'baseline');
    run(['scan', dir, '--baseline', 'write']);
    expect(fs.existsSync(path.join(dir, PRODUCT.baselineFile))).toBe(true);
    const r = run(['scan', dir, '--baseline']);
    const rep = JSON.parse(r.out);
    expect(rep.verdict).toBe('GO');
    expect(rep.summary.suppressed).toBeGreaterThan(0);
    expect(r.code).toBe(0);
  });
  it('resolve records a dismissal and the next scan suppresses it', () => {
    const dir = materialise(path.join(FIXTURES, 'apps', 'cf-hono-vuln'), 'resolve');
    const rep = JSON.parse(run(['scan', dir]).out);
    const f = rep.findings.find((x: any) => x.rule === 'AUTH008');
    expect(run(['resolve', f.id, dir]).code).toBe(2);
    const r = run(['resolve', f.id, '--dismiss', 'cron route is behind Cloudflare Access', dir]);
    expect(r.code).toBe(0);
    const cfg = JSON.parse(fs.readFileSync(path.join(dir, PRODUCT.configFile), 'utf8'));
    expect(cfg.ignore[0].finding).toBe(f.id);
    const after = JSON.parse(run(['scan', dir]).out);
    expect(after.findings.find((x: any) => x.id === f.id).suppressed.source).toBe('config');
  });
  it('honours inline ignore comments with a reason', () => {
    const dir = materialise(path.join(FIXTURES, 'rules', 'AUTH004', 'bad'), 'inline');
    const file = path.join(dir, 'src/index.ts');
    const t = fs
      .readFileSync(file, 'utf8')
      .replace(
        "  if (request.headers.get('x-api-key')",
        `  // ${PRODUCT.ignoreComment} AUTH004: compared after hashing upstream\n  if (request.headers.get('x-api-key')`,
      );
    fs.writeFileSync(file, t);
    const rep = JSON.parse(run(['scan', dir, '--only', 'AUTH004']).out);
    expect(rep.findings.length).toBe(1);
    expect(rep.findings[0].suppressed.source).toBe('inline');
    expect(rep.summary.suppressed).toBe(1);
  });
  it('map, rules and explain work', () => {
    const m = run(['map', path.join(tmp, 'vuln'), '--format', 'text']);
    expect(m.out).toContain('Anyone on the internet');
    expect(JSON.parse(run(['rules']).out).length).toBeGreaterThan(50);
    expect(run(['explain', 'AUTH001', '--format', 'text']).out).toContain('# AUTH001');
    expect(run(['explain', 'NOPE01']).code).toBe(2);
  });
  it('a repeat scan is served from the disk cache with the same findings; --no-cache turns it off', () => {
    const dir = materialise(path.join(FIXTURES, 'apps', 'cf-raw-vuln'), 'cached');
    const env = { ...ENV, SECURITY_PREFLIGHT_CACHE_DIR: path.join(tmp, 'cache-cli') };
    const a = JSON.parse(run(['scan', dir], ROOT, env).out);
    const b = JSON.parse(run(['scan', dir], ROOT, env).out);
    expect(a.stats.cache).toBe('cold');
    expect(b.stats.cache).toBe('warm');
    expect(b.findings.map((f: any) => [f.id, f.code_hash])).toEqual(a.findings.map((f: any) => [f.id, f.code_hash]));
    expect(fs.readdirSync(path.join(tmp, 'cache-cli')).some(n => n.startsWith('scan-'))).toBe(true);
    // nothing is written inside the scanned project
    expect(fs.existsSync(path.join(dir, PRODUCT.projectDir))).toBe(false);
    expect(JSON.parse(run(['scan', dir, '--no-cache'], ROOT, env).out).stats.cache).toBe('off');
    const off = JSON.parse(run(['scan', dir, '--no-network'], ROOT, env).out);
    expect(off.verdict).toBe(a.verdict);
  });
  it('sarif output is valid JSON with results', () => {
    const r = run(['scan', path.join(tmp, 'vuln'), '--format', 'sarif']);
    const s = JSON.parse(r.out);
    expect(s.version).toBe('2.1.0');
    expect(s.runs[0].results.length).toBeGreaterThan(5);
  });
});
