// The actions the classifier reads from one or more commands, in compact form.
//   node scripts/dev.mjs scripts/devtools/try-classify.ts [--ps|--cmd] "<command>" …
import { classify } from '../../packages/core/src/gate/classify';
let dialect: 'posix' | 'powershell' | 'cmd' = 'posix';
const pkg = JSON.stringify({
  scripts: { deploy: 'npm run build && wrangler deploy', build: 'vite build', predeploy: 'npm i left-pad' },
});
for (const c of process.argv.slice(2)) {
  if (c === '--ps') {
    dialect = 'powershell';
    continue;
  }
  if (c === '--cmd') {
    dialect = 'cmd';
    continue;
  }
  if (c === '--posix') {
    dialect = 'posix';
    continue;
  }
  const acts = classify(c, {
    cwd: '/w/app',
    dialect,
    guarded: ['/data/sp'],
    readFile: p => (p.endsWith('package.json') ? pkg : null),
  });
  console.log(
    JSON.stringify(c),
    '=>',
    JSON.stringify(
      acts.map(a => ({
        ...a,
        cwd: undefined,
        packages: 'packages' in a ? a.packages.map(p => p.name ?? `(${p.source})`) : undefined,
      })),
    ),
  );
}
