// Which files in the assets directory will be uploaded and served.
import ignore from 'ignore';
import type { ScanContext } from '../../context';
import type { Project } from '../../project/detect';
import { joinPath, under } from '../../project/detect';

// Verified in wrangler 4.152 source: Workers assets always skip /.assetsignore, /_redirects, /_headers,
// plus the patterns in <assets dir>/.assetsignore. Pages uploads skip _worker.js, _redirects, _headers,
// _routes.json, functions, **/.DS_Store, **/node_modules, **/.git, .wrangler.
const WORKERS_DEFAULT = ['/.assetsignore', '/_redirects', '/_headers'];
const PAGES_DEFAULT = [
  '/_worker.js',
  '/_redirects',
  '/_headers',
  '/_routes.json',
  '/functions',
  '.DS_Store',
  'node_modules',
  '.git',
  '/.wrangler',
];

export interface AssetView {
  dir: string;
  isRoot: boolean;
  files: string[];
  dirs: string[];
  pages: boolean;
}

export function assetView(ctx: ScanContext, p: Project): AssetView | null {
  if (!p.assetsDir) return null;
  const dir = p.assetsDir;
  const pages = p.kind === 'pages';
  const ig = ignore().add(pages ? PAGES_DEFAULT : WORKERS_DEFAULT);
  if (!pages) {
    const t = ctx.text(joinPath(dir, '.assetsignore'));
    if (t) ig.add(t);
  }
  const rel = (f: string) => (dir === '.' ? f : f.slice(dir.length + 1));
  const ok = (r: string) => {
    try {
      return !ig.ignores(r);
    } catch {
      return true;
    }
  };
  const files = ctx.files.filter(f => under(f, dir) && f !== dir && ok(rel(f)));
  const dirs = ctx.source.skippedDirs().filter(d => under(d, dir) && ok(rel(d) + '/'));
  return { dir, isRoot: dir === p.root, files, dirs, pages };
}

export function runsWorkerFirst(p: Project, urlPath: string): boolean {
  const a = p.wrangler?.assets;
  if (!a) return false;
  if (a.runWorkerFirst === true) return true;
  if (!Array.isArray(a.runWorkerFirst)) return false;
  let hit = false;
  for (const pat of a.runWorkerFirst) {
    const neg = pat.startsWith('!');
    const body = neg ? pat.slice(1) : pat;
    const re = new RegExp('^' + body.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
    if (re.test(urlPath)) hit = !neg;
  }
  return hit;
}
