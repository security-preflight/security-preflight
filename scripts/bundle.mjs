// Bundle the CLI with zero runtime dependencies. Three entry points share chunks:
//   security-preflight.mjs   the CLI
//   hook.mjs                 the small hook entry: stdin reader, classifier, secret matcher, adapters
//   ship-worker.mjs          the ship and push gate's scan, in a worker thread the hook can stop at its deadline
// The dependency code and the engine are separate chunks, loaded only when a gate needs them.
import { build } from 'esbuild';
import { copyFileSync, mkdirSync, readdirSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { fingerprintDefine } from './fingerprint.mjs';

export async function bundle(outdir = 'packages/cli/dist', root = '.') {
  rmSync(outdir, { recursive: true, force: true });
  await build({
    entryPoints: {
      'security-preflight': join(root, 'packages/cli/src/index.ts'),
      hook: join(root, 'packages/cli/src/hook/entry.ts'),
      'ship-worker': join(root, 'packages/cli/src/gate/ship-worker.ts'),
    },
    bundle: true,
    splitting: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    outdir,
    outExtension: { '.js': '.mjs' },
    chunkNames: 'chunk-[hash]',
    banner: {
      js: "#!/usr/bin/env node\nimport { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);",
    },
    legalComments: 'none',
    define: fingerprintDefine(root),
    logLevel: 'warning',
  });
  const files = readdirSync(outdir).map(f => ({ f, size: statSync(join(outdir, f)).size }));
  return { outdir, files, total: files.reduce((s, x) => s + x.size, 0) };
}

/** The published package carries the schemas (package.json `files`); the repository keeps one copy at schemas/. */
export function copySchemas(root = '.') {
  const to = join(root, 'packages/cli/schemas');
  mkdirSync(to, { recursive: true });
  for (const f of readdirSync(join(root, 'schemas')))
    if (f.endsWith('.json')) copyFileSync(join(root, 'schemas', f), join(to, f));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  copySchemas();
  const r = await bundle();
  if (r.total > 5 * 1024 * 1024) {
    console.error(`bundle too large: ${r.total}`);
    process.exitCode = 1;
  } else
    console.log(
      `bundled ${r.outdir}: ${r.files.length} files, ${(r.total / 1024).toFixed(0)} KB (hook.mjs ${(r.files.find(x => x.f === 'hook.mjs').size / 1024).toFixed(0)} KB)`,
    );
}
