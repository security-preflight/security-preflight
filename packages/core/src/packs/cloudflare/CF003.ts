import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import type { Severity } from '../../schema/types';
import { assetView } from './assets';
import { keyLine } from '../../project/wrangler';

const SENSITIVE: Array<[RegExp, Severity, string]> = [
  [/(^|\/)\.env(\.[\w.-]+)?$/i, 'critical', 'environment file'],
  [/(^|\/)\.dev\.vars(\.[\w.-]+)?$/i, 'critical', '.dev.vars secrets file'],
  [/\.(pem|key|p8|p12|pfx|jks|keystore)$|(^|\/)id_(rsa|ed25519)$/i, 'critical', 'private key'],
  [/(^|\/)\.npmrc$|(^|\/)credentials\.json$|service[-_]?account[^/]*\.json$/i, 'critical', 'credentials file'],
  [/(^|\/)wrangler\.(toml|json|jsonc)$/, 'high', 'Wrangler config'],
  [/\.(sql|sqlite3?|db|db-wal|db-shm)$/i, 'high', 'database file or dump'],
  [/\.(bak|backup|old|orig|swp)$|(^|\/)[^/]*(backup|dump|export)[^/]*\.(zip|tar|gz|tgz|json|csv)$/i, 'high', 'backup'],
  [/(^|\/)(package-lock\.json|\.gitignore|tsconfig\.json)$/, 'low', 'project file'],
];
const EXAMPLE = /\.(example|sample|template)$/i;

export const CF003: Rule = {
  id: 'CF003',
  title: 'Assets directory publishes files it should not',
  severity: 'high',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'Everything in the assets directory is uploaded and served to anyone, before the Worker runs. Secrets files, keys, database dumps, the git folder or the whole project then become downloadable.',
    fix: 'Point the assets directory at a folder that holds only public files (a build output such as dist or public), move the sensitive files out, or list them in <assets>/.assetsignore. Rotate any secret that was published.',
    steps: [
      'Move sensitive files out of the assets directory.',
      'Add an .assetsignore for anything that must stay (Workers).',
      'Redeploy, then request the file URL to confirm 404.',
      'Rotate secrets that were exposed.',
    ],
    verify: 'curl -s -o /dev/null -w "%{http_code}" <base>/<file path>   # expect 404',
    bad: '"assets": { "directory": "." }',
    good: '"assets": { "directory": "./public" }   # public/ holds only built files',
    refs: [
      'https://developers.cloudflare.com/workers/static-assets/binding/#ignoring-assets',
      'https://developers.cloudflare.com/workers/static-assets/',
    ],
  },
  run(ctx, p) {
    const view = assetView(ctx, p);
    const w = p.wrangler;
    if (!view || !w) return [];
    const out: RawFinding[] = [];
    const built = /(^|\/)(dist|build|out|\.output|_site)$/.test(view.dir);
    const st = built ? ('needs_review' as const) : ('confirmed' as const);
    const cfgLine = keyLine(
      w.text,
      view.pages ? 'pages_build_output_dir' : 'directory',
      view.pages ? undefined : 'assets',
    );
    if (view.isRoot) {
      out.push({
        rule: 'CF003',
        project: p.root,
        file: w.file,
        line: cfgLine,
        evidence: `assets directory is the project root (${view.dir}): every file in the project is public`,
        anchor: 'root',
        status: 'confirmed',
        severity: 'critical',
        title: 'The project root is the assets directory',
      });
    }
    for (const d of view.dirs) {
      const base = d.split('/').pop()!;
      if (base === '.git' || base === 'node_modules')
        out.push({
          rule: 'CF003',
          project: p.root,
          file: w.file,
          line: cfgLine,
          evidence: `${d}/ is inside the assets directory and will be uploaded`,
          anchor: d,
          group: d,
          status: st,
          severity: base === '.git' ? 'critical' : 'high',
          title: `${base}/ is published as static files`,
        });
    }
    for (const f of view.files) {
      if (EXAMPLE.test(f)) continue;
      const hit = SENSITIVE.find(([re]) => re.test(f));
      let sev: Severity | null = hit ? hit[1] : null;
      let what = hit?.[2] ?? '';
      if (!hit && /\.map$/.test(f)) {
        const t = ctx.text(f) ?? '';
        if (/"sourcesContent"\s*:\s*\[\s*"/.test(t.slice(0, 200000))) {
          sev = 'medium';
          what = 'source map with full sources';
        }
      }
      if (!sev) continue;
      if (view.isRoot && sev === 'low') continue;
      out.push({
        rule: 'CF003',
        project: p.root,
        file: f,
        line: 1,
        evidence: `${f} (${what}) is inside the assets directory ${view.dir} and will be served`,
        anchor: f,
        group: f,
        status: st,
        severity: sev,
        title: `${what[0].toUpperCase() + what.slice(1)} is published as a static file`,
      });
    }
    return out;
  },
};
