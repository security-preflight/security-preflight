// A stand-in for npm, the npm downloads API, PyPI, deps.dev and OSV, answering in the response shapes verified live
// (see packages/core/src/deps/clients.ts). Real recorded bodies (fixtures/deps/recorded.json) are served first;
// everything else is built from a small "world" description per fixture. No network.
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { FetchLike } from '../../packages/core/src/deps/types';
import { FIXTURES } from './fixtures';

export interface WorldVersion {
  published?: string;
  deprecated?: string;
  scripts?: Record<string, string>;
  yanked?: boolean;
}
export interface WorldPackage {
  versions: Record<string, WorldVersion>;
  latest?: string;
  created?: string;
  downloads?: number;
  description?: string;
}
export interface World {
  npm?: Record<string, WorldPackage>;
  pypi?: Record<string, WorldPackage>;
  /** scope -> package names it publishes; a scope not listed is unclaimed */
  scopes?: Record<string, string[]>;
  /** "npm:name@version" or "npm:name@" (any version) -> advisory ids */
  osv?: Record<string, string[]>;
  /** advisory details not in the recordings */
  vulns?: Record<string, unknown>;
  /** URLs that time out */
  slow?: string[];
}

const RECORDED: { responses: Record<string, { status: number; body: string }>; lodash_4_17_15_ids: string[] } =
  JSON.parse(fs.readFileSync(path.join(process.env.SP_FIXTURES ?? FIXTURES, 'deps', 'recorded.json'), 'utf8'));
export const LODASH_IDS = RECORDED.lodash_4_17_15_ids;

export interface FakeRegistry {
  fetch: FetchLike;
  calls: string[];
}

export function fakeRegistry(world: World): FakeRegistry {
  const calls: string[] = [];
  const res = (status: number, body: unknown) => ({
    status,
    ok: status >= 200 && status < 300,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  });
  const fetch: FetchLike = async (url, init) => {
    calls.push(`${init?.method ?? 'GET'} ${url}${init?.body ? ' ' + init.body : ''}`);
    if (world.slow?.some(s => url.includes(s))) {
      await new Promise((_, reject) => {
        const t = setTimeout(() => reject(Object.assign(new Error('aborted'), { name: 'TimeoutError' })), 30000);
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          reject(Object.assign(new Error('aborted'), { name: 'TimeoutError' }));
        });
      });
    }
    const rec = RECORDED.responses[url];
    if (rec && (init?.method ?? 'GET') === 'GET') return res(rec.status, rec.body);
    const u = new URL(url);
    if (u.host === 'registry.npmjs.org') {
      const org = /^\/-\/org\/([^/]+)\/package$/.exec(u.pathname);
      if (org) {
        const scope = '@' + decodeURIComponent(org[1]);
        const list = world.scopes?.[scope];
        return list
          ? res(200, Object.fromEntries(list.map(n => [n, 'write'])))
          : res(404, { error: 'Scope not found' });
      }
      const m = /^\/((?:@[^/]+(?:%2[Ff]|\/))?[^/]+)\/([^/]+)$/.exec(u.pathname);
      if (!m) return res(404, '"Not Found"');
      const name = decodeURIComponent(m[1]);
      const ver = decodeURIComponent(m[2]);
      const p = world.npm?.[name];
      if (!p) return res(404, '"Not Found"');
      const v = ver === 'latest' ? (p.latest ?? Object.keys(p.versions).pop()!) : ver;
      const vv = p.versions[v];
      if (!vv) return res(404, `"version not found: ${ver}"`);
      return res(200, {
        name,
        version: v,
        description: p.description ?? '',
        deprecated: vv.deprecated,
        scripts: vv.scripts,
      });
    }
    if (u.host === 'api.npmjs.org') {
      const names = decodeURIComponent(u.pathname.replace('/downloads/point/last-week/', '')).split(',');
      if (names.length === 1) {
        const p = world.npm?.[names[0]];
        return p
          ? res(200, { downloads: p.downloads ?? 0, package: names[0] })
          : res(404, { error: `package ${names[0]} not found` });
      }
      return res(
        200,
        Object.fromEntries(
          names.map(n => [n, world.npm?.[n] ? { downloads: world.npm[n].downloads ?? 0, package: n } : null]),
        ),
      );
    }
    if (u.host === 'pypi.org') {
      const name = decodeURIComponent(u.pathname.split('/')[2]);
      const p = world.pypi?.[name];
      if (!p) return res(404, { message: 'Not Found' });
      const releases = Object.fromEntries(
        Object.entries(p.versions).map(([v, x]) => [
          v,
          [{ upload_time_iso_8601: x.published ?? p.created ?? '2020-01-01T00:00:00Z', yanked: !!x.yanked }],
        ]),
      );
      return res(200, {
        info: { name, version: p.latest ?? Object.keys(p.versions).pop() },
        releases,
        ownership: { roles: [] },
      });
    }
    if (u.host === 'api.deps.dev') {
      if (u.pathname === '/v3alpha/versionbatch') {
        const body = JSON.parse(init?.body ?? '{}');
        return res(200, {
          responses: (body.requests ?? []).map((r: any) => {
            const eco = r.versionKey.system === 'NPM' ? 'npm' : 'pypi';
            const pub = (world as any)[eco]?.[r.versionKey.name]?.versions?.[r.versionKey.version]?.published;
            return pub ? { request: r, version: { versionKey: r.versionKey, publishedAt: pub } } : { request: r };
          }),
          nextPageToken: '',
        });
      }
      const m = /^\/v3\/systems\/(npm|pypi)\/packages\/(.+)$/.exec(u.pathname);
      if (m) {
        const p = (world as any)[m[1]]?.[decodeURIComponent(m[2])] as WorldPackage | undefined;
        if (!p) return res(404, 'package not found');
        return res(200, {
          versions: Object.entries(p.versions).map(([v, x]) => ({
            versionKey: { version: v },
            publishedAt: x.published ?? p.created,
          })),
        });
      }
    }
    if (u.host === 'api.osv.dev') {
      if (u.pathname === '/v1/querybatch') {
        const body = JSON.parse(init?.body ?? '{}');
        return res(200, {
          results: (body.queries ?? []).map((q: any) => {
            const eco = q.package.ecosystem === 'npm' ? 'npm' : 'pypi';
            const ids = world.osv?.[`${eco}:${q.package.name}@${q.version ?? ''}`] ?? [];
            return ids.length ? { vulns: ids.map(id => ({ id, modified: '2026-01-01T00:00:00Z' })) } : {};
          }),
        });
      }
      const m = /^\/v1\/vulns\/(.+)$/.exec(u.pathname);
      if (m) {
        const v = world.vulns?.[decodeURIComponent(m[1])];
        return v ? res(200, v) : res(404, { code: 5, message: 'Bug not found.' });
      }
    }
    return res(404, 'unknown');
  };
  return { fetch, calls };
}

/** The world of a fixture directory (registry.json), or an empty world. */
export function worldOf(dir: string): World {
  const f = path.join(dir, 'registry.json');
  return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : {};
}
