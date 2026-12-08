import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';

export const WEB002: Rule = {
  id: 'WEB002',
  title: 'CORS wildcard on routes that need a login',
  severity: 'medium',
  category: 'web',
  pack: 'universal',
  experimental: true,
  note: 'Whether a wildcard matters depends on how the login travels (cookie vs bearer token); the extractor does not yet link the CORS middleware to each route reliably.',
  docs: {
    why: "A wildcard lets any website call these routes from a visitor's browser. With bearer tokens kept in the page this is usually harmless; with cookies or ambient credentials it exposes data.",
    fix: 'List your own origins in the CORS configuration for authenticated routes.',
    verify: "curl -si -H 'Origin: https://evil.example' <base>/api/… | grep -i access-control-allow-origin",
    bad: "app.use('/api/*', cors())  // origin '*' on logged-in routes",
    good: "app.use('/api/*', cors({ origin: ['https://app.example.com'] }))",
    refs: ['https://hono.dev/docs/middleware/builtin/cors'],
  },
  review: {
    question: 'Do these routes use cookies or other ambient credentials?',
    confirm_if: 'they authenticate with cookies',
    dismiss_if: 'they only accept bearer tokens from the page',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status !== 'found' || !r.guard.kinds.includes('session')) continue;
      const m = ctx.model(r.file);
      if (!m) continue;
      const wild = m.calls.find(
        c =>
          c.callee === 'cors' &&
          (!c.args.length ||
            (c.args[0]?.k === 'obj' && c.args[0].parts?.[c.args[0].keys!.indexOf('origin')]?.value === '*')),
      );
      if (!wild) continue;
      out.push({
        rule: 'WEB002',
        project: p.root,
        file: r.file,
        line: wild.line,
        evidence: `cors() with origin * covers ${r.method} ${r.path}, which uses a session`,
        anchor: 'cors',
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
