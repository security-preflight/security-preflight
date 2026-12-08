import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId, exposureOf } from '../../surface/index';
import { routeText } from '../helpers';

const ALLOW =
  /allow(ed)?_?(list|hosts|Hosts|Domains|Origins)|ALLOWED|hostname\s*(===|!==|\.endsWith)|\.host\s*(===|!==)|isAllowed|safeUrl|validUrl|new Set\(\s*\[\s*['"`][a-z0-9.-]+\.[a-z]{2,}/;

export const INJ004: Rule = {
  id: 'INJ004',
  title: 'Server fetches a URL the caller supplies (SSRF, open proxy)',
  severity: 'medium',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: 'A route that fetches any URL it is given turns your Worker into a proxy: attackers hide behind your IP, reach internal services and run up your bill.',
    fix: 'Allow only fixed hosts (an allowlist of hostnames), require https, and cap response size and time.',
    verify: 'Call the route with url=https://example.org/: it must refuse hosts outside the list.',
    bad: "const r = await fetch(c.req.query('url'))",
    good: "const u = new URL(c.req.query('url')); if (!ALLOWED.has(u.hostname)) return c.json({ error: 'host' }, 400)",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html'],
  },
  review: {
    question: 'Can a caller make the server fetch any host?',
    confirm_if: 'the URL comes from the request and no hostname allowlist is checked',
    dismiss_if: 'the host is fixed or checked against an allowlist',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (!r.effects.includes('fetch_caller_url')) continue;
      if (exposureOf(r) === 'admin') continue; // admin tools that fetch a URL they are given are trusted
      if (ALLOW.test(routeText(ctx, r))) continue;
      const ev = r.effectEvidence['fetch_caller_url'];
      out.push({
        rule: 'INJ004',
        project: p.root,
        file: ev.file,
        line: ev.line,
        evidence: `${r.method} ${r.path} fetches a URL taken from the request`,
        anchor: `${r.method} ${r.path}`,
        status: 'needs_review',
        surface: [routeId(r)],
        severity: r.guard.status === 'none_found' ? 'high' : 'medium',
      });
    }
    return out;
  },
};
