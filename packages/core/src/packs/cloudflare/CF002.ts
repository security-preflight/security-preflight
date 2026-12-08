import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { keyLine } from '../../project/wrangler';

export const CF002: Rule = {
  id: 'CF002',
  title: 'App reachable on workers.dev or preview URLs as well as its custom domain',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'Zone rules (WAF, Access, rate limiting, bot protection) apply to your custom domain only. The workers.dev and preview hostnames reach the same Worker without them.',
    fix: 'Set "workers_dev": false and "preview_urls": false when the Worker is served on routes or a custom domain, or protect those hostnames with Access.',
    verify:
      'curl -s -o /dev/null -w "%{http_code}" https://<name>.<subdomain>.workers.dev/   # expect 404 or an Access login',
    bad: '{ "routes": [{ "pattern": "app.example.com", "custom_domain": true }], "workers_dev": true }',
    good: '{ "routes": [{ "pattern": "app.example.com", "custom_domain": true }], "workers_dev": false, "preview_urls": false }',
    refs: [
      'https://developers.cloudflare.com/workers/wrangler/configuration/#workersdev',
      'https://developers.cloudflare.com/workers/configuration/previews/',
    ],
  },
  run(ctx, p) {
    const w = p.wrangler;
    if (!w || p.kind !== 'worker' || !w.routes.length) return [];
    const out: RawFinding[] = [];
    // Verified against wrangler 4.x: workers_dev defaults to (routes.length === 0); preview_urls left unset keeps the current setting.
    // only the project's code can read Access headers (reading every file here takes seconds on a large site)
    const usesAccess = p.codeFiles.some(
      f => !ctx.isMinified(f) && /cf-access-authenticated-user-email|cf-access-jwt-assertion/i.test(ctx.text(f) ?? ''),
    );
    if (w.workersDev === true)
      out.push({
        rule: 'CF002',
        project: p.root,
        file: w.file,
        line: keyLine(w.text, 'workers_dev'),
        evidence: 'workers_dev: true with routes or a custom domain',
        anchor: 'workers_dev',
        status: 'confirmed',
        severity: usesAccess ? 'high' : 'medium',
      });
    if (w.previewUrls === true)
      out.push({
        rule: 'CF002',
        project: p.root,
        file: w.file,
        line: keyLine(w.text, 'preview_urls'),
        evidence: 'preview_urls: true with routes or a custom domain',
        anchor: 'preview_urls',
        status: 'confirmed',
        severity: usesAccess ? 'high' : 'medium',
      });
    return out;
  },
};
