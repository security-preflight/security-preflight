// The surface: every way into the app, with guards and effects.
import type { ScanContext } from '../context';
import type { Exposure, SurfaceEntry, SurfaceKind } from '../schema/types';
import { extractRouterRoutes } from './routers';
import { extractPagesRoutes, extractRawRoutes } from './raw';
import type { RouteInfo } from './types';

export const ADMIN_PATH =
  /\/(admin|superadmin|super-admin|root|internal|backoffice|ops-admin|manage|management|platform-admin|dashboard\/admin)(\/|$|-)/i;
export const WRITE_EFFECTS = ['db_write', 'kv_write', 'r2_write'];

export function buildRoutes(ctx: ScanContext): RouteInfo[] {
  const all: RouteInfo[] = [];
  for (const p of ctx.projects) {
    if (!ctx.reachableFiles(p).length) continue;
    const routes = [...extractRouterRoutes(ctx, p), ...extractRawRoutes(ctx, p), ...extractPagesRoutes(ctx, p)];
    const seen = new Set<string>();
    for (const r of routes) {
      const k = `${r.method} ${r.path} ${r.file}:${r.line}`;
      if (seen.has(k)) continue;
      seen.add(k);
      all.push(r);
    }
  }
  return all;
}

/** A guard made only of rate limits or challenges: it slows callers down but does not identify them. */
export function throttleOnly(r: RouteInfo): boolean {
  return (
    r.guard.status === 'found' &&
    r.guard.kinds.length > 0 &&
    r.guard.kinds.every(k => k === 'rate_limit' || k === 'challenge')
  );
}

export function routeId(r: RouteInfo): string {
  return `route:${r.method} ${r.path}`;
}

export function exposureOf(r: RouteInfo): Exposure {
  const g = r.guard;
  if (g.status === 'none_found') return 'public';
  if (g.status === 'unknown') return 'unknown';
  if (throttleOnly(r)) return 'public';
  if (g.identity_source === 'client_header' || g.identity_source === 'client_param') return 'public';
  if (ADMIN_PATH.test(r.path) || g.names.some(n => /admin|root|super|owner|platform|operator|manager|staff/i.test(n)))
    return 'admin';
  return 'authenticated';
}

export function surfaceKind(r: RouteInfo): SurfaceKind {
  if (/webhook|\/hooks?\/|\/stripe|\/callback|\/notify|\/ipn\b/i.test(r.path)) return 'webhook';
  if (/\b(cron|tasks?|jobs?|tick|scheduled)\b/i.test(r.path)) return 'cron_http';
  return 'http_route';
}

export function describe(r: RouteInfo): string {
  const e = new Set(r.effects);
  const bits: string[] = [];
  if (e.has('db_write')) bits.push('writes the database');
  else if (e.has('db_read')) bits.push('reads the database');
  if (e.has('kv_write')) bits.push('writes KV');
  if (e.has('r2_write')) bits.push('writes files to R2');
  const paid = r.effects.filter(x => x.startsWith('paid_api:')).map(x => x.slice(9));
  if (paid.length) bits.push('calls ' + paid.join(', '));
  if (e.has('email')) bits.push('sends email');
  if (e.has('sms')) bits.push('sends SMS or WhatsApp');
  if (e.has('env_exposure')) bits.push('returns environment values');
  if (e.has('fetch_caller_url')) bits.push('fetches a URL the caller gives');
  return bits.join(', ') || 'no effects seen';
}

export function toSurfaceEntry(r: RouteInfo): SurfaceEntry {
  return {
    id: routeId(r),
    kind: surfaceKind(r),
    project: r.project,
    method: r.method,
    path: r.path,
    location: { file: r.file, line: r.line },
    guard: {
      status: r.guard.status,
      kinds: r.guard.kinds,
      identity_source: r.guard.identity_source,
      evidence: r.guard.evidence,
    },
    effects: r.effects,
    inputs: r.inputs,
    exposure: exposureOf(r),
    description: describe(r),
  };
}
