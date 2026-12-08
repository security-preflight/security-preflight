// Run a TypeScript dev entry: node scripts/dev.mjs <entry.ts> [args]
import { build } from 'esbuild';
import { pathToFileURL } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fingerprintDefine } from './fingerprint.mjs';
const [entry, ...rest] = process.argv.slice(2);
const out = join(tmpdir(), 'preflight-dev-' + process.pid + '.mjs');
await build({
  entryPoints: [entry],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: out,
  logLevel: 'error',
  define: fingerprintDefine(),
  banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
});
process.argv = [process.argv[0], entry, ...rest];
await import(pathToFileURL(out).href);
