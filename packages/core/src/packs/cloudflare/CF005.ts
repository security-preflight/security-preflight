import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { assetView, runsWorkerFirst } from './assets';

const PROTECTED_PAGE =
  /(^|\/|-|_)(admin|superadmin|dashboard|staff|manage|management|internal|backoffice|operator|ops|console|vendor-dashboard|waiter)[^/]*\.html?$/i;
const DATA_FILE =
  /(^|\/)[^/]*(users?|customers?|guests?|bookings?|orders?|export|backup|dump|leads?|emails?|contacts?|members?|staff|passwords?|tokens?|private|secret|invoices?|payments?|reservations?|patients?|clients?)[^/]*\.(json|csv|tsv|xlsx?|txt|ndjson|xml)$/i;

export const CF005: Rule = {
  id: 'CF005',
  title: 'Protected pages or data files inside the assets directory',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: "Static assets are served before the Worker runs (unless run_worker_first covers the path), so the Worker's login check never sees these requests. An admin page is only a shell if it fetches protected APIs; a data file is simply public.",
    fix: 'Move data files out of the assets directory and serve them from a guarded route. For admin pages, make sure every API they call is guarded, or add the path to assets.run_worker_first and check the session in the Worker.',
    verify:
      'curl -s <base>/<file path> without a login: data files must answer 401/404; admin pages must contain no data.',
    bad: 'public/exports/guests.json',
    good: 'Guests are served by GET /api/admin/guests behind requireAdmin; public/ holds only the page shell.',
    refs: ['https://developers.cloudflare.com/workers/static-assets/routing/worker-script/'],
  },
  review: {
    question: 'Does this file contain private data, or is it only a page shell that loads data from guarded APIs?',
    confirm_if: 'it contains private data, or the APIs it calls are not guarded',
    dismiss_if: 'it is a shell and its APIs are guarded',
  },
  run(ctx, p) {
    const view = assetView(ctx, p);
    if (!view || view.isRoot) return [];
    const out: RawFinding[] = [];
    for (const f of view.files) {
      const url = '/' + (view.dir === '.' ? f : f.slice(view.dir.length + 1));
      if (runsWorkerFirst(p, url) || runsWorkerFirst(p, url.replace(/\.html?$/, ''))) continue;
      if (
        DATA_FILE.test(f) &&
        !/manifest|package|tsconfig|locales?\/|i18n|translations?|schema|config\.json|\.map$/i.test(f)
      ) {
        out.push({
          rule: 'CF005',
          project: p.root,
          file: f,
          line: 1,
          evidence: `${url} is a data file served without the Worker`,
          anchor: f,
          group: 'data',
          status: 'needs_review',
          severity: 'high',
          title: 'Data file served as a public static asset',
        });
      } else if (PROTECTED_PAGE.test(f)) {
        out.push({
          rule: 'CF005',
          project: p.root,
          file: f,
          line: 1,
          evidence: `${url} is served without the Worker's checks`,
          anchor: f,
          group: 'pages',
          status: 'needs_review',
          severity: 'medium',
          title: 'Admin or staff page served as a public static asset',
        });
      }
    }
    return out;
  },
};
