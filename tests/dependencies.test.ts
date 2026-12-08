// Dependency checks: manifests and lockfiles, registry lookups (local stand-in), look-alike names.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { collectInventory, parsePackageArgs } from '../packages/core/src/deps/manifests';
import { lookupDependencies } from '../packages/core/src/deps/check';
import { judgeDecl, verdictFor } from '../packages/core/src/deps/judge';
import { lookalikeOf, closestReal } from '../packages/core/src/deps/lookalike';
import { FIXTURES, NOW, loadFixture, scanFixtureWithDeps } from './support/fixtures';
import { fakeRegistry } from './support/registry';

describe('dependency inventory', () => {
  const inv = (files: Record<string, string>, tracked: Set<string> | null = null) =>
    collectInventory(new MemorySource(files, 'deps', tracked));
  const pkg = JSON.stringify({
    name: 'app',
    dependencies: { lodash: '^4.17.0', '@scope/x': '^1.0.0' },
    devDependencies: { vitest: '3.2.7' },
  });
  it('reads package-lock v3 and v1', () => {
    const v3 = inv({
      'package.json': pkg,
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': {},
          'node_modules/lodash': { version: '4.17.21' },
          'node_modules/@scope/x': { version: '1.2.0' },
          'node_modules/vitest': { version: '3.2.7', dev: true },
          'node_modules/tinyspy': { version: '4.0.3', dev: true },
        },
      }),
    });
    expect(v3.decls.find(d => d.name === 'lodash')!.version).toBe('4.17.21');
    expect(v3.decls.find(d => d.name === 'tinyspy')!.direct).toBe(false);
    const v1 = inv({
      'package.json': pkg,
      'package-lock.json': JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          lodash: { version: '4.17.20' },
          debug: { version: '4.3.4', dependencies: { ms: { version: '2.1.2' } } },
        },
      }),
    });
    expect(v1.decls.find(d => d.name === 'lodash')!.version).toBe('4.17.20');
    expect(v1.decls.some(d => d.name === 'ms' && d.version === '2.1.2' && !d.direct)).toBe(true);
  });
  it('reads pnpm-lock v6 and v9', () => {
    const v6 = `lockfileVersion: '6.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.0\n        version: 4.17.21\n      '@scope/x':\n        specifier: ^1.0.0\n        version: 1.2.0(react@18.2.0)\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n    dev: false\n\n  /@scope/x@1.2.0(react@18.2.0):\n    resolution: {integrity: sha512-y}\n\n  /react@18.2.0:\n    resolution: {integrity: sha512-z}\n`;
    const a = inv({ 'package.json': pkg, 'pnpm-lock.yaml': v6 });
    expect(a.decls.find(d => d.name === '@scope/x')!.version).toBe('1.2.0');
    expect(a.decls.some(d => d.name === 'react' && !d.direct)).toBe(true);
    const v9 = `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.0\n        version: 4.17.21\n\npackages:\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  lodash@4.17.21: {}\n`;
    const b = inv({ 'package.json': pkg, 'pnpm-lock.yaml': v9 });
    expect(b.decls.find(d => d.name === 'lodash')!.version).toBe('4.17.21');
    expect(b.decls.some(d => d.name === 'ms' && d.version === '2.1.3')).toBe(true);
  });
  it('reads yarn.lock v1 and Berry, and bun.lock', () => {
    const y1 = `# yarn lockfile v1\n\nlodash@^4.17.0:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n\n"@scope/x@^1.0.0":\n  version "1.2.0"\n  resolved "https://npm.corp.example/@scope/x/-/x-1.2.0.tgz"\n`;
    const a = inv({ 'package.json': pkg, 'yarn.lock': y1 });
    expect(a.decls.find(d => d.name === 'lodash')!.version).toBe('4.17.21');
    expect(a.decls.find(d => d.name === '@scope/x')!.privateRegistry).toBe('npm.corp.example');
    const berry = `__metadata:\n  version: 8\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n`;
    expect(inv({ 'package.json': pkg, 'yarn.lock': berry }).decls.find(d => d.name === 'lodash')!.version).toBe(
      '4.17.21',
    );
    const bun = `{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "app" } },\n  "packages": {\n    "lodash": ["lodash@4.17.21", "", {}, "sha512-x"],\n    "ms": ["ms@2.1.3", "", {}, "sha512-y"],\n  }\n}\n`;
    const c = inv({ 'package.json': pkg, 'bun.lock': bun });
    expect(c.decls.find(d => d.name === 'lodash')!.version).toBe('4.17.21');
  });
  it('reads requirements, pyproject (PEP 621, Poetry, uv) and Pipfile, with index configuration', () => {
    const r = inv({
      'requirements.txt':
        '--extra-index-url https://pypi.corp.example/simple\nrequests==2.32.3\nflask>=3.0\n-e git+https://github.com/x/y.git#egg=yy\ninternal_tool @ https://files.corp.example/t.whl\n',
    });
    expect(r.decls.find(d => d.name === 'requests')!.version).toBe('2.32.3');
    expect(r.decls.find(d => d.name === 'flask')!.mixedRegistry).toBe('pypi.corp.example');
    expect(r.decls.find(d => d.name === 'yy')!.kind).toBe('git');
    expect(r.issues.some(i => i.kind === 'unpinned')).toBe(true);
    const uv = inv({
      'pyproject.toml': `[project]\nname = "svc"\ndependencies = ["httpx>=0.27", "Corp_Auth==1.0"]\n\n[dependency-groups]\ndev = ["pytest"]\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.example/simple"\nexplicit = true\n\n[tool.uv.sources]\ncorp-auth = { index = "corp" }\n`,
      'uv.lock': `version = 1\n\n[[package]]\nname = "svc"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n[[package]]\nname = "httpx"\nversion = "0.28.1"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "corp-auth"\nversion = "1.0"\nsource = { registry = "https://pypi.corp.example/simple" }\n\n[[package]]\nname = "anyio"\nversion = "4.9.0"\nsource = { registry = "https://pypi.org/simple" }\n`,
    });
    expect(uv.decls.find(d => d.name === 'httpx')!.version).toBe('0.28.1');
    expect(uv.decls.find(d => d.name === 'corp-auth')!.privateRegistry).toBe('pypi.corp.example');
    expect(uv.decls.find(d => d.name === 'pytest')!.dev).toBe(true);
    expect(uv.decls.some(d => d.name === 'anyio' && !d.direct)).toBe(true);
    expect(uv.decls.some(d => d.name === 'svc')).toBe(false);
    const poetry = inv({
      'pyproject.toml': `[tool.poetry]\nname = "x"\n[tool.poetry.dependencies]\npython = "^3.12"\ndjango = "5.1.2"\nlocal = { path = "../local" }\n[tool.poetry.group.dev.dependencies]\nruff = "^0.6"\n`,
    });
    expect(poetry.decls.find(d => d.name === 'django')!.version).toBe('5.1.2');
    expect(poetry.decls.find(d => d.name === 'local')!.kind).toBe('file');
    expect(poetry.decls.some(d => d.name === 'python')).toBe(false);
    expect(poetry.issues.some(i => i.kind === 'no_lockfile')).toBe(true);
    const pip = inv({
      Pipfile: `[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n\n[packages]\nrequests = "==2.32.3"\n\n[dev-packages]\npytest = "*"\n`,
    });
    expect(pip.decls.find(d => d.name === 'requests')!.version).toBe('2.32.3');
  });
  it('never treats workspace, file, link or local names as registry packages, and skips fixture folders', () => {
    const r = inv({
      'package.json': JSON.stringify({
        name: 'root',
        dependencies: { a: 'workspace:*', b: 'file:../b', c: 'link:../c', shared: '^1.0.0' },
      }),
      'packages/shared/package.json': JSON.stringify({ name: 'shared' }),
      'fixtures/demo/package.json': JSON.stringify({ dependencies: { 'made-up-fixture-pkg': '1.0.0' } }),
    });
    expect(r.decls.filter(d => d.kind === 'registry')).toEqual([]);
    expect(r.decls.some(d => d.name === 'made-up-fixture-pkg')).toBe(false);
  });
  it('maps an npm scope to a private registry from .npmrc', () => {
    const r = inv({
      'package.json': JSON.stringify({ dependencies: { '@corp/ui': '^2.0.0', left: '^1.0.0' } }),
      '.npmrc': '@corp:registry=https://npm.corp.example/\n',
    });
    expect(r.decls.find(d => d.name === '@corp/ui')!.privateRegistry).toBe('npm.corp.example');
    expect(r.decls.find(d => d.name === 'left')!.privateRegistry).toBeNull();
  });
  it('reports an untracked lockfile', () => {
    const r = inv(
      { 'package.json': pkg, 'package-lock.json': '{"lockfileVersion":3,"packages":{}}' },
      new Set(['package.json']),
    );
    expect(r.issues.some(i => i.kind === 'lock_untracked')).toBe(true);
  });
  it('parses explicit package arguments', () => {
    const { decls, errors } = parsePackageArgs([
      'npm:left-pad@1.3.0',
      'pypi:Requests==2.32.3',
      '@babel/parser',
      'pypi:bad name',
    ]);
    expect(decls.map(d => `${d.ecosystem}:${d.name}@${d.version ?? ''}`)).toEqual([
      'npm:left-pad@1.3.0',
      'pypi:requests@2.32.3',
      'npm:@babel/parser@',
    ]);
    expect(errors.length).toBe(1);
  });
});

describe('dependency lookups', () => {
  const inv = (files: Record<string, string>) => collectInventory(new MemorySource(files, 'deps'));
  it('sends only package names and versions, and never names served by a private registry', async () => {
    const reg = fakeRegistry({
      npm: { 'left-pad': { versions: { '1.3.0': {} }, created: '2015-01-01T00:00:00Z', downloads: 100000 } },
    });
    await lookupDependencies(
      inv({
        'package.json': JSON.stringify({ dependencies: { 'left-pad': '1.3.0', '@corp/secret-sauce': '^1.0.0' } }),
        '.npmrc': '@corp:registry=https://npm.corp.example/\n',
      }),
      { fetch: reg.fetch, cache: null, budgetMs: 5000, now: NOW },
    );
    expect(reg.calls.length).toBeGreaterThan(0);
    expect(reg.calls.join('\n')).not.toMatch(/secret-sauce|corp/);
  });
  it('a timeout makes the check incomplete, never "missing"', async () => {
    const reg = fakeRegistry({ slow: ['registry.npmjs.org', 'api.osv.dev', 'api.npmjs.org'] });
    const data = await lookupDependencies(
      inv({ 'package.json': JSON.stringify({ dependencies: { 'some-real-package': '1.0.0' } }) }),
      { fetch: reg.fetch, cache: null, budgetMs: 400, now: NOW },
    );
    expect(data.report.status).toBe('incomplete');
    const d = data.inventory.decls[0];
    expect(judgeDecl(d, data, NOW).filter(h => h.rule === 'DEP001')).toEqual([]);
  }, 20000);
  it('uses the response cache on the second run', async () => {
    const store = new Map<string, unknown>();
    const cache = {
      get: (k: string) => store.get(k),
      set: (k: string, v: unknown) => {
        store.set(k, v);
      },
    };
    const world = {
      npm: {
        'left-pad': {
          versions: { '1.3.0': { published: '2018-04-09T01:10:45Z' } },
          created: '2015-01-01T00:00:00Z',
          downloads: 100000,
        },
      },
    };
    const i = inv({
      'package.json': JSON.stringify({ dependencies: { 'left-pad': '1.3.0' } }),
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: { 'node_modules/left-pad': { version: '1.3.0' } },
      }),
    });
    const a = fakeRegistry(world);
    await lookupDependencies(i, { fetch: a.fetch, cache, budgetMs: 5000, now: NOW });
    const b = fakeRegistry(world);
    const data = await lookupDependencies(i, { fetch: b.fetch, cache, budgetMs: 5000, now: NOW });
    expect(b.calls.length).toBe(0);
    expect(data.report.status).toBe('complete');
  });
  it('groups transitive advisories into one finding per lockfile', async () => {
    const lock = {
      lockfileVersion: 3,
      packages: { 'node_modules/app-lib': { version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.15' } },
    };
    const files = {
      'package.json': JSON.stringify({ name: 'x', dependencies: { 'app-lib': '1.0.0' } }),
      'package-lock.json': JSON.stringify(lock),
    };
    const world = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'rules', 'DEP003', 'bad', 'registry.json'), 'utf8'));
    world.npm['app-lib'] = {
      versions: { '1.0.0': { published: '2020-01-01T00:00:00Z' } },
      created: '2020-01-01T00:00:00Z',
      downloads: 50000,
    };
    const reg = fakeRegistry(world);
    const source = new MemorySource(files, 'tr');
    const data = await lookupDependencies(collectInventory(source), {
      fetch: reg.fetch,
      cache: null,
      budgetMs: 5000,
      now: NOW,
    });
    const f = scan(source, { now: NOW, config: null, deps: data, only: ['DEP003'] }).all;
    expect(f.length).toBe(1);
    expect(f[0].evidence).toMatch(/1 transitive package with known vulnerabilities: lodash@4.17.15/);
  });
  it('a scan with dependency findings reports them, with a verdict per package', async () => {
    const r = await scanFixtureWithDeps(path.join(FIXTURES, 'rules', 'DEP002', 'bad'));
    expect(r.report.dependencies!.block).toBe(1);
    expect(r.report.verdict).toBe('NO-GO');
    const d = r.deps.inventory.decls.find(x => x.name === 'crossenv')!;
    expect(verdictFor(judgeDecl(d, r.deps, NOW), true)).toBe('block');
  });
  it('without the network, the inventory and DEP007 still run and the report says why', async () => {
    const l = loadFixture(path.join(FIXTURES, 'rules', 'DEP007', 'bad'));
    const data = await lookupDependencies(collectInventory(l.source), {
      fetch: null,
      cache: null,
      budgetMs: 100,
      offlineNote: '--no-network',
    });
    const { report, all } = scan(l.source, { now: NOW, config: null, deps: data });
    expect(report.dependencies!.status).toBe('skipped');
    expect(report.dependencies!.note).toMatch(/--no-network/);
    expect(all.some(f => f.rule === 'DEP007')).toBe(true);
  });
});

describe('look-alikes', () => {
  it('finds typing mistakes of popular names and leaves popular names alone', () => {
    expect(lookalikeOf('npm', 'expres')?.original).toBe('express');
    expect(lookalikeOf('npm', 'lodahs')?.how).toBe('two swapped letters');
    expect(lookalikeOf('npm', 'react')).toBeNull();
    expect(lookalikeOf('npm', 'preact')).toBeNull();
    expect(lookalikeOf('pypi', 'reqeusts')?.original).toBe('requests');
    expect(closestReal('npm', 'cross-envv')).toBe('cross-env');
  });
});
