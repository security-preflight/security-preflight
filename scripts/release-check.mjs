// The tarball test: pack the package, install the tarball into a scratch project with a scratch npm cache,
// prefix and config, and run the installed bins (the .cmd shims on Windows): --version, scan, gate on the test names,
// init --dry-run, init --yes, a hook call through the copied runtime, doctor, uninstall; then init again from an
// npx-style cache folder that is deleted afterwards, to prove the copied runtime does not point into it.
//
//   node scripts/release-check.mjs [--node <path to node>] [--from-package] [--keep] [--json]
//
// --node          the Node binary (and its bundled npm) to pack, install and run with; default: this one
// --from-package  pack packages/cli as it is (after `npm run build`); default: a staging copy with a fresh bundle,
//                 so packages/cli/dist is never touched while the tests run
// Never touches the network (npm runs --offline; the tool runs with SECURITY_PREFLIGHT_OFFLINE=1), the real home,
// the real npm cache or config, or the tool's default data, cache and config folders.
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const opt = n => {
  const i = argv.indexOf(n);
  return i >= 0 ? argv[i + 1] : undefined;
};
const NODE = path.resolve(opt('--node') ?? process.execPath);
const WIN = process.platform === 'win32';

/** npm's own entry next to a Node binary (the layout of the nodejs.org downloads and installers). */
export function npmCli(node = NODE) {
  const dir = path.dirname(node);
  for (const c of [
    path.join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(dir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ])
    if (fs.existsSync(c)) return c;
  return null;
}

export async function releaseCheck({ node = NODE, fromPackage = false, keep = false } = {}) {
  const npm = npmCli(node);
  if (!npm) return { skipped: `npm not found next to ${node}` };
  const S = fs.mkdtempSync(path.join(os.tmpdir(), 'sp-release-'));
  // the tool names its files by their real path; the temp folder may be spelled through a link or a short name
  const realS = fs.realpathSync.native(S);
  const real = p => path.join(realS, path.relative(S, p));
  const steps = [];
  const out = { node, nodeVersion: '', scratch: S, steps, tarball: null };
  const emptyRc = path.join(S, 'empty.npmrc');
  fs.writeFileSync(emptyRc, '');
  const emptyGlobalRc = path.join(S, 'empty-global.npmrc');
  fs.writeFileSync(emptyGlobalRc, '');
  const pathSep = WIN ? ';' : ':';
  const pathKey = Object.keys(process.env).find(k => k.toLowerCase() === 'path') ?? 'PATH';
  const baseEnv = { ...process.env };
  for (const k of Object.keys(baseEnv)) if (/^(npm_|SECURITY_PREFLIGHT_)/i.test(k)) delete baseEnv[k];
  const env = {
    ...baseEnv,
    [pathKey]: path.dirname(node) + pathSep + (process.env[pathKey] ?? ''),
    npm_config_cache: path.join(S, 'npm-cache'),
    npm_config_prefix: path.join(S, 'npm-prefix'),
    npm_config_userconfig: emptyRc,
    npm_config_globalconfig: emptyGlobalRc,
    npm_config_offline: 'true',
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    npm_config_loglevel: 'error',
    SECURITY_PREFLIGHT_HOME: path.join(S, 'home'),
    SECURITY_PREFLIGHT_DATA_DIR: path.join(S, 'data'),
    SECURITY_PREFLIGHT_CACHE_DIR: path.join(S, 'cache'),
    SECURITY_PREFLIGHT_CONFIG_DIR: path.join(S, 'config'),
    SECURITY_PREFLIGHT_OFFLINE: '1',
    GIT_CONFIG_GLOBAL: emptyRc,
    GIT_CONFIG_NOSYSTEM: '1',
  };
  fs.mkdirSync(env.SECURITY_PREFLIGHT_HOME, { recursive: true });
  const run = (cmd, args, cwd, { verbatim = false } = {}) => {
    const t0 = Date.now();
    const r = spawnSync(cmd, args, {
      cwd,
      env,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 120000,
      maxBuffer: 64 * 1024 * 1024,
      windowsVerbatimArguments: verbatim,
    });
    return {
      code: r.status,
      out: r.stdout ?? '',
      err: (r.stderr ?? '') + (r.error ? String(r.error) : ''),
      ms: Date.now() - t0,
    };
  };
  const step = (name, ok, detail = '') => {
    steps.push({ name, ok: !!ok, detail: String(detail).slice(0, 600) });
    return ok;
  };
  try {
    out.nodeVersion = run(node, ['--version'], S).out.trim();
    // 1. the package folder to pack
    let pkgDir = path.join(ROOT, 'packages', 'cli');
    if (!fromPackage) {
      pkgDir = path.join(S, 'stage');
      fs.mkdirSync(pkgDir, { recursive: true });
      for (const f of fs.readdirSync(path.join(ROOT, 'packages', 'cli')))
        if (!['dist', 'node_modules', 'schemas'].includes(f))
          fs.cpSync(path.join(ROOT, 'packages', 'cli', f), path.join(pkgDir, f), { recursive: true });
      fs.mkdirSync(path.join(pkgDir, 'schemas'));
      for (const f of fs.readdirSync(path.join(ROOT, 'schemas')))
        fs.copyFileSync(path.join(ROOT, 'schemas', f), path.join(pkgDir, 'schemas', f));
      const { bundle } = await import(pathToFileURL(path.join(ROOT, 'scripts', 'bundle.mjs')).href);
      await bundle(path.join(pkgDir, 'dist'), ROOT);
    }
    // 2. npm pack
    const packDir = path.join(S, 'pack');
    fs.mkdirSync(packDir);
    const p = run(node, [npm, 'pack', '--json', '--pack-destination', packDir], pkgDir);
    if (!step('npm pack', p.code === 0, p.code === 0 ? '' : p.err || p.out)) return out;
    const info = JSON.parse(p.out.slice(p.out.indexOf('[')))[0];
    const tgz = path.join(packDir, info.filename);
    out.tarball = {
      file: info.filename,
      size: fs.statSync(tgz).size,
      unpackedSize: info.unpackedSize,
      entryCount: info.entryCount,
      files: info.files.map(f => `${f.path} ${f.size}`),
    };
    const names = info.files.map(f => f.path);
    step(
      'tarball holds the bundle, README, LICENSE, CHANGELOG, schemas and package.json only',
      [
        'dist/security-preflight.mjs',
        'dist/hook.mjs',
        'dist/ship-worker.mjs',
        'README.md',
        'LICENSE',
        'CHANGELOG.md',
        'schemas/report.v1.json',
        'schemas/gate.v1.json',
        'schemas/packages.v1.json',
        'package.json',
      ].every(n => names.includes(n)) &&
        names.every(n =>
          /^(dist\/[\w.-]+\.mjs|schemas\/[\w.-]+\.json|README\.md|LICENSE|CHANGELOG\.md|package\.json)$/.test(n),
        ),
      names.join(', '),
    );
    const manifest = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
    step(
      'package.json: no dependencies, no install scripts',
      !manifest.dependencies && !manifest.scripts && !manifest.optionalDependencies && !manifest.peerDependencies,
      JSON.stringify(manifest.scripts ?? {}),
    );
    // 3. install into a scratch project
    const proj = path.join(S, 'consumer');
    fs.mkdirSync(proj);
    fs.writeFileSync(
      path.join(proj, 'package.json'),
      JSON.stringify({ name: 'sp-release-consumer', version: '1.0.0', private: true }),
    );
    const inst = run(node, [npm, 'install', tgz, '--no-audit', '--no-fund', '--offline'], proj);
    if (
      !step('npm install <tarball> (offline, scratch cache, prefix and config)', inst.code === 0, inst.err || inst.out)
    )
      return out;
    const bin = path.join(proj, 'node_modules', '.bin');
    const pkg = path.join(proj, 'node_modules', 'security-preflight');
    // run an installed bin: the .cmd shim on Windows (through cmd.exe), the shell shim elsewhere
    const q = a => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a);
    const binRun = (name, args, cwd) =>
      WIN
        ? run('cmd.exe', ['/d', '/s', '/c', `"${[path.join(bin, name + '.cmd'), ...args].map(q).join(' ')}"`], cwd, {
            verbatim: true,
          })
        : run(path.join(bin, name), args, cwd);
    for (const name of ['security-preflight', 'preflight']) {
      const v = binRun(name, ['--version'], proj);
      step(
        `${name}${WIN ? '.cmd' : ''} --version`,
        v.code === 0 && v.out.trim() === manifest.version,
        v.out.trim() || v.err,
      );
    }
    // 4. scan a fixture (read-only, no network)
    const fixture = path.join(S, 'fixture');
    fs.mkdirSync(path.join(fixture, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(fixture, 'wrangler.jsonc'),
      JSON.stringify({
        name: 'x',
        main: 'src/index.ts',
        compatibility_date: '2026-06-01',
        d1_databases: [{ binding: 'DB', database_name: 'app', database_id: '00000000-0000-0000-0000-000000000001' }],
      }),
    );
    // a Worker with request input pasted into SQL (INJ001, confirmed, high): NO-GO
    fs.writeFileSync(
      path.join(fixture, 'src', 'index.ts'),
      [
        "import { Hono } from 'hono'",
        'const app = new Hono()',
        "app.get('/api/q', async (c) => c.json(await c.env.DB.prepare(`SELECT * FROM t WHERE a = '${c.req.query('a')}'`).all()))",
        'export default app',
        '',
      ].join('\n'),
    );
    const sc = binRun('security-preflight', ['scan', fixture, '--format', 'json', '--no-network'], proj);
    let report = null;
    try {
      report = JSON.parse(sc.out);
    } catch {
      /* below */
    }
    step(
      'scan <fixture> --format json',
      report &&
        report.schema === 'security-preflight.report/v1' &&
        report.findings.some(f => f.rule === 'INJ001') &&
        sc.code === 1,
      report
        ? `${report.verdict}, ${report.findings.length} ${report.findings.length === 1 ? 'finding' : 'findings'}, exit ${sc.code}`
        : sc.err || sc.out.slice(0, 300),
    );
    // 5. the gate on the test names
    for (const [cmd, rule] of [
      ['npm install security-preflight-test-malware', /known malicious package \(TEST ENTRY/],
      ['pip install security-preflight-test-missing', /does not exist on PyPI \(TEST ENTRY/],
    ]) {
      const g = binRun('security-preflight', ['gate', cmd, '--json'], proj);
      let d = null;
      try {
        d = JSON.parse(g.out);
      } catch {
        /* below */
      }
      step(
        `gate "${cmd}"`,
        g.code === 2 && d?.decision === 'deny' && rule.test(d.agent_message),
        d ? `${d.decision}, exit ${g.code}` : g.err || g.out,
      );
    }
    // 6. init, the hook through the copied runtime, doctor, uninstall
    const app = path.join(S, 'app');
    fs.mkdirSync(app);
    fs.writeFileSync(path.join(app, 'package.json'), '{"name":"app","version":"1.0.0"}');
    run('git', ['init', '-q', '-b', 'main'], app);
    const settings = path.join(env.SECURITY_PREFLIGHT_HOME, '.claude', 'settings.json');
    const dry = binRun('security-preflight', ['init', '--agent', 'claude', '--dry-run'], app);
    step(
      'init --dry-run',
      dry.code === 0 &&
        dry.out.includes(real(settings)) &&
        /Dry run: nothing changed/.test(dry.out) &&
        !fs.existsSync(settings),
      dry.out.split('\n').slice(0, 3).join(' | ') || dry.err,
    );
    const hookFromSettings = () => {
      const j = JSON.parse(fs.readFileSync(settings, 'utf8'));
      const h = j.hooks.PreToolUse.flatMap(g => g.hooks).find(
        x => Array.isArray(x.args) && /hook\.mjs$/.test(x.args[0]),
      );
      return h;
    };
    const callHook = (h, cwd) =>
      spawnSync(h.command === 'node' ? node : h.command, h.args, {
        cwd,
        env,
        input: JSON.stringify({
          session_id: 'r',
          cwd,
          permission_mode: 'default',
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'npm install security-preflight-test-malware' },
        }),
        encoding: 'utf8',
        windowsHide: true,
        timeout: 60000,
      });
    const init = binRun('security-preflight', ['init', '--agent', 'claude', '--yes'], app);
    if (
      !step(
        'init --yes',
        init.code === 0 && fs.existsSync(settings),
        init.out
          .split('\n')
          .filter(l => /applied|baseline|gate blocks/i.test(l))
          .join(' | ') || init.err,
      )
    )
      return out;
    const h = hookFromSettings();
    const runtimeOk =
      h && path.resolve(h.args[0]).startsWith(real(env.SECURITY_PREFLIGHT_DATA_DIR)) && fs.existsSync(h.args[0]);
    step(
      'hook entries point at the copied runtime in the data folder',
      runtimeOk,
      h ? `${h.command} ${h.args.join(' ')}` : 'no entry',
    );
    const hr = callHook(h, app);
    step(
      'a hook call through the copied runtime denies the test package',
      /"permissionDecision":"deny"/.test(hr.stdout ?? '') && /TEST ENTRY/.test(hr.stdout ?? ''),
      (hr.stdout ?? '').slice(0, 200) || hr.stderr,
    );
    const doc = binRun('security-preflight', ['doctor', '--json'], app);
    let dj = null;
    try {
      dj = JSON.parse(doc.out);
    } catch {
      /* below */
    }
    step(
      'doctor (network off)',
      doc.code === 0 && dj?.ok === true,
      dj ? dj.checks.map(c => `${c.ok ? 'ok' : 'FAIL'} ${c.name}`).join('; ') : doc.err || doc.out,
    );
    const un = binRun('security-preflight', ['uninstall', '--yes', '--purge'], app);
    step(
      'uninstall --yes --purge',
      un.code === 0 &&
        !fs.existsSync(settings) &&
        !fs.existsSync(path.join(env.SECURITY_PREFLIGHT_DATA_DIR, 'runtime')),
      un.out.trim() || un.err,
    );
    // 7. init from an npx-style cache folder that disappears afterwards
    const npxPkg = path.join(env.npm_config_cache, '_npx', 'a1b2c3d4e5f60718', 'node_modules', 'security-preflight');
    fs.cpSync(pkg, npxPkg, { recursive: true });
    const ni = run(
      node,
      [path.join(npxPkg, 'dist', 'security-preflight.mjs'), 'init', '--agent', 'claude', '--yes', '--no-first-scan'],
      app,
    );
    step(
      'init from an npx cache folder',
      ni.code === 0 && fs.existsSync(settings),
      ni.out.split('\n').find(l => /applied/i.test(l)) || ni.err,
    );
    fs.rmSync(path.join(env.npm_config_cache, '_npx'), { recursive: true, force: true });
    const h2 = hookFromSettings();
    step(
      'the entries do not point into the npx cache',
      h2 && !JSON.stringify(h2).includes('_npx'),
      h2 ? h2.args[0] : 'no entry',
    );
    const hr2 = callHook(h2, app);
    step(
      'the hook still works after the npx cache folder is gone',
      /"permissionDecision":"deny"/.test(hr2.stdout ?? ''),
      (hr2.stdout ?? '').slice(0, 120) || hr2.stderr,
    );
    const un2 = binRun('security-preflight', ['uninstall', '--yes', '--purge'], app);
    step('uninstall again', un2.code === 0 && !fs.existsSync(settings), un2.out.trim() || un2.err);
    return out;
  } catch (e) {
    step('release check crashed', false, e?.stack ?? e);
    return out;
  } finally {
    out.ok = steps.length > 0 && steps.every(s => s.ok);
    if (!keep) {
      try {
        fs.rmSync(S, { recursive: true, force: true });
      } catch {
        /* a Windows handle may linger */
      }
    }
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const r = await releaseCheck({ fromPackage: argv.includes('--from-package'), keep: argv.includes('--keep') });
  if (argv.includes('--json')) process.stdout.write(JSON.stringify(r, null, 2) + '\n');
  else if (r.skipped) process.stdout.write(`skipped: ${r.skipped}\n`);
  else {
    process.stdout.write(`release check with ${r.nodeVersion} (${r.node})\n`);
    if (r.tarball)
      process.stdout.write(
        `tarball ${r.tarball.file}: ${r.tarball.size} bytes packed, ${r.tarball.unpackedSize} unpacked, ${r.tarball.entryCount} files\n${r.tarball.files.map(f => '  ' + f).join('\n')}\n`,
      );
    for (const s of r.steps)
      process.stdout.write(`${s.ok ? 'ok  ' : 'FAIL'} ${s.name}${s.detail ? `: ${s.detail}` : ''}\n`);
  }
  process.exitCode = r.skipped ? 0 : r.ok ? 0 : 1;
}
