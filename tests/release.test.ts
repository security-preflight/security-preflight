// The published package: its metadata, and the tarball test (scripts/release-check.mjs): pack, install into a
// scratch project with scratch npm state, run the installed bins. Skips when npm is not next to this Node.
// Set SP_RELEASE_NODE to the path of another Node binary (Node 20) to run the tarball test with it as well.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { PRODUCT } from '../packages/core/src/product';
import { ROOT } from './support/fixtures';

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'packages', 'cli', 'package.json'), 'utf8'));

describe('the package', () => {
  it('is ready to publish: name, version from product.ts, bins, module, engines, files, homepage, repository, licence', () => {
    expect(pkg.name).toBe(PRODUCT.npmPackage);
    expect(pkg.version).toBe(PRODUCT.version);
    expect(pkg.bin).toEqual({
      [PRODUCT.cliName]: 'dist/security-preflight.mjs',
      [PRODUCT.shortCliName]: 'dist/security-preflight.mjs',
    });
    expect(pkg.type).toBe('module');
    expect(pkg.engines).toEqual({ node: '>=20' });
    expect(pkg.files.sort()).toEqual(['CHANGELOG.md', 'LICENSE', 'README.md', 'dist', 'schemas']);
    expect(pkg.homepage).toBe(PRODUCT.homepage);
    expect(pkg.homepage).toBe('https://securitypreflight.dev');
    expect(pkg.license).toBe('MIT');
    expect(pkg.repository).toEqual({
      type: 'git',
      url: 'git+https://github.com/security-preflight/security-preflight.git',
      directory: 'packages/cli',
    });
    expect(pkg.bugs).toEqual({ url: 'https://github.com/security-preflight/security-preflight/issues' });
    for (const k of ['dependencies', 'optionalDependencies', 'peerDependencies', 'scripts', 'private'])
      expect(pkg[k], k).toBeUndefined();
    expect(pkg.keywords.length).toBeGreaterThan(3);
  });
  it('carries a README, an MIT LICENSE and a CHANGELOG for this version', () => {
    const dir = path.join(ROOT, 'packages', 'cli');
    expect(fs.readFileSync(path.join(dir, 'LICENSE'), 'utf8')).toMatch(/^MIT License/);
    expect(fs.readFileSync(path.join(dir, 'CHANGELOG.md'), 'utf8')).toContain(`## ${PRODUCT.version}`);
    const readme = fs.readFileSync(path.join(dir, 'README.md'), 'utf8');
    const top = readme.split('\n').slice(0, 30).join('\n');
    for (const must of [`npx ${PRODUCT.cliName} init`, 'Exit codes', 'on disk', 'schemas/report.v1.json'])
      expect(top, must).toContain(must);
    // no hype words, no exclamation marks, no em-dashes, only squat-proof package names in install lines
    expect(readme).not.toMatch(/[!—]|military-grade|unhackable|100 ?% secure|revolutionary|seamless|next-generation/i);
    for (const m of readme.matchAll(/(?:npm (?:install|i)|pip install|npx) ([\w@./-]+)/g))
      expect([PRODUCT.npmPackage, `${PRODUCT.name}-test-malware`, `${PRODUCT.name}-test-missing`], m[0]).toContain(
        m[1],
      );
  });
  it('names the product domain without a hyphen in every file of the repository', () => {
    const bad = `${PRODUCT.name}.dev`;
    // the website (site/) is a separate package with its own tests
    const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
      cwd: ROOT,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    })
      .split('\0')
      .filter(f => f && !f.startsWith('site/') && f !== 'tests/release.test.ts' && fs.existsSync(path.join(ROOT, f)));
    const hits = files.filter(
      f =>
        fs.statSync(path.join(ROOT, f)).size < 4 * 1024 * 1024 &&
        fs.readFileSync(path.join(ROOT, f), 'utf8').includes(bad),
    );
    expect(files.length).toBeGreaterThan(100);
    expect(hits).toEqual([]);
  });
});

describe('the tarball', () => {
  it('installs from the packed tarball and works through the installed bins', async () => {
    const { releaseCheck } = await import(pathToFileURL(path.join(ROOT, 'scripts', 'release-check.mjs')).href);
    const nodes = [process.execPath, ...(process.env.SP_RELEASE_NODE ? [process.env.SP_RELEASE_NODE] : [])];
    for (const node of nodes) {
      const r = await releaseCheck({ node });
      if (r.skipped) {
        console.warn(`tarball test skipped: ${r.skipped}`);
        continue;
      }
      const failed = r.steps.filter((s: any) => !s.ok);
      expect(failed, `${r.nodeVersion}: ${JSON.stringify(failed, null, 1)}`).toEqual([]);
      expect(r.steps.length).toBeGreaterThanOrEqual(18);
      expect(r.tarball.size).toBeLessThan(2 * 1024 * 1024);
    }
  }, 600000);
});
