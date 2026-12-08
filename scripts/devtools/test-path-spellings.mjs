// The test suite with the temporary folder spelled another way than its real path, so every folder the tests create
// reaches the tool in that spelling: a Windows short name (8.3) and a link (a junction on Windows, a symbolic link
// elsewhere). The plain run is `npm test`.
//   node scripts/devtools/test-path-spellings.mjs [vitest arguments, for example a test file]
// The folders are created under the OS temp folder and kept for the next run. A setting the machine cannot provide
// (short names off for the volume, or not Windows) is skipped and said so. Exit code 1 when a run fails.
import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const VITEST = path.join(ROOT, 'node_modules', 'vitest', 'vitest.mjs');
const extra = process.argv.slice(2);
const tmp = fs.realpathSync.native(os.tmpdir());

/** The 8.3 spelling of an existing folder, or null when the volume keeps no short names. */
function shortName(dir) {
  const out = execFileSync('cmd.exe', ['/d', '/s', '/c', `"for %I in ("${dir}") do @echo %~sI"`], {
    encoding: 'utf8',
    windowsVerbatimArguments: true,
    windowsHide: true,
  }).trim();
  return out && path.basename(out).toLowerCase() !== path.basename(dir).toLowerCase() ? out : null;
}

/** A link at `link` to `target`, made once and checked on later runs. */
function ensureLink(target, link) {
  fs.mkdirSync(target, { recursive: true });
  try {
    if (fs.realpathSync.native(link) === fs.realpathSync.native(target)) return;
    fs.rmSync(link, { recursive: false, force: true });
  } catch {
    /* not there yet */
  }
  fs.symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
}

function settings() {
  const out = [];
  if (process.platform === 'win32') {
    // a short name exists only for a segment longer than 8.3; this folder name is kept short so messages that name
    // a path relative to a temp folder stay within their length caps
    const long = path.join(tmp, 'sp-spellings');
    fs.mkdirSync(long, { recursive: true });
    const short = shortName(long);
    out.push(short ? { name: 'short name', dir: short } : { name: 'short name', skip: 'short names are off here' });
  } else out.push({ name: 'short name', skip: 'Windows only' });
  const link = path.join(tmp, 'sp-spelling-link');
  try {
    ensureLink(path.join(tmp, 'sp-spelling-real'), link);
    out.push({ name: process.platform === 'win32' ? 'junction' : 'symbolic link', dir: link });
  } catch (e) {
    out.push({ name: 'link', skip: `no link could be made (${e.code ?? e.message})` });
  }
  return out;
}

function runSuite(dir) {
  return new Promise(resolve => {
    const env = { ...process.env, TEMP: dir, TMP: dir, TMPDIR: dir };
    const p = spawn(process.execPath, [VITEST, 'run', ...extra], { cwd: ROOT, env, windowsHide: true });
    let text = '';
    p.stdout.on('data', d => (text += d));
    p.stderr.on('data', d => (text += d));
    p.on('close', code => resolve({ code, text: text.replace(/\u001b\[[0-9;]*m/g, '') }));
  });
}

let failed = false;
for (const s of settings()) {
  if (s.skip) {
    console.log(`${s.name}: skipped (${s.skip})`);
    continue;
  }
  console.log(`${s.name}: TEMP=${s.dir} ...`);
  const r = await runSuite(s.dir);
  const lines = r.text.split(/\r?\n/);
  const totals = lines.filter(l => /^\s*(Test Files|Tests)\s/.test(l)).map(l => l.trim());
  console.log(totals.length ? totals.map(l => '  ' + l).join('\n') : '  (no totals: see the output below)');
  if (r.code !== 0) {
    failed = true;
    const fails = [...new Set(lines.filter(l => /^\s*FAIL\s/.test(l)).map(l => l.trim()))];
    console.log(fails.length ? fails.map(l => '  ' + l).join('\n') : r.text.slice(-4000));
  }
}
process.exitCode = failed ? 1 : 0;
