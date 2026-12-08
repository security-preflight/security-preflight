// Registry and advisory clients. Response shapes, as verified against the live services:
//   npm      GET registry.npmjs.org/<name>/<version|latest>   200 version manifest; 404 "Not Found" (no package) or "version not found: x"
//            GET registry.npmjs.org/-/org/<scope>/package     200 { "<pkg>": "write" } ; 404 "Scope not found"
//   downloads GET api.npmjs.org/downloads/point/last-week/a,b  { a: { downloads }, b: null }; one name: { downloads, package }
//   PyPI     GET pypi.org/pypi/<name>/json                     info, releases{ver:[{upload_time_iso_8601, yanked}]}, 404 when missing
//   deps.dev GET api.deps.dev/v3/systems/<sys>/packages/<name> versions[{ versionKey, publishedAt }]
//            POST api.deps.dev/v3alpha/versionbatch             responses[{ request, version?: { publishedAt } }] (alpha API)
//   OSV      POST api.osv.dev/v1/querybatch                     results[{ vulns?: [{ id, modified }] }]
//            GET  api.osv.dev/v1/vulns/<id>                     id, summary, aliases, severity[{type, score}], affected, database_specific
// Only package names and versions are sent. A failed or timed-out lookup is 'error', never 'missing'.
import type { Advisory, DepCache, Ecosystem, FetchLike, PackageFacts, VersionFacts } from './types';
import { TTL } from './types';
import { compareVersions, cvss3Score, labelScore } from './score';

export class Budget {
  readonly deadline: number;
  incomplete = new Set<string>();
  requests = 0;
  private active = 0;
  private waiting: Array<() => void> = [];
  constructor(
    ms: number,
    private readonly perRequestMs = 6000,
    private readonly concurrency = 8,
  ) {
    this.deadline = Date.now() + ms;
  }
  /** At most `concurrency` requests in flight across every lookup. */
  async acquire(): Promise<void> {
    if (this.active < this.concurrency) {
      this.active++;
      return;
    }
    await new Promise<void>(r => this.waiting.push(r));
    this.active++;
  }
  release(): void {
    this.active--;
    const n = this.waiting.shift();
    if (n) n();
  }
  left(): number {
    return this.deadline - Date.now();
  }
  signal(): AbortSignal {
    return AbortSignal.timeout(Math.max(50, Math.min(this.perRequestMs, this.left())));
  }
}

export interface Net {
  fetch: FetchLike;
  cache: DepCache | null;
  budget: Budget;
}

type Got = { status: number; body: string } | null;

async function get(
  net: Net,
  url: string,
  what: string,
  init?: { method?: string; body?: string; headers?: Record<string, string> },
): Promise<Got> {
  if (net.budget.left() <= 50) {
    net.budget.incomplete.add(`${what}: time budget used up`);
    return null;
  }
  await net.budget.acquire();
  try {
    if (net.budget.left() <= 50) {
      net.budget.incomplete.add(`${what}: time budget used up`);
      return null;
    }
    net.budget.requests++;
    let r;
    try {
      r = await net.fetch(url, { ...init, signal: net.budget.signal() });
    } catch (e: any) {
      // one retry for a dropped connection (not for a timeout), while the budget allows
      if (/abort|timeout/i.test(String(e?.name) + String(e?.message)) || net.budget.left() < 500) throw e;
      r = await net.fetch(url, { ...init, signal: net.budget.signal() });
    }
    return { status: r.status, body: await r.text() };
  } catch (e: any) {
    net.budget.incomplete.add(
      `${what}: ${/abort|timeout/i.test(String(e?.name) + String(e?.message)) ? 'timed out' : 'network error'}`,
    );
    return null;
  } finally {
    net.budget.release();
  }
}

function cached<T>(net: Net, key: string): T | undefined {
  return net.cache?.get(key) as T | undefined;
}
function store(net: Net, key: string, v: unknown, ttl: number): void {
  net.cache?.set(key, v, ttl);
}

/** Run tasks with at most n at once. */
export async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>): Promise<void> {
  let i = 0;
  const worker = async () => {
    while (i < items.length) {
      const x = items[i++];
      await fn(x);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
}

export function npmPath(name: string): string {
  return name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name);
}

const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall'];

/** npm: does the package (and this version) exist; deprecation and install scripts of the version. */
export async function npmVersion(net: Net, name: string, version: string | null): Promise<PackageFacts> {
  const key = `npm:doc:${name}@${version ?? 'latest'}`;
  const hit = cached<PackageFacts>(net, key);
  if (hit) return hit;
  const facts: PackageFacts = { ecosystem: 'npm', name, status: 'error', versions: {} };
  const one = async (v: string): Promise<'ok' | 'no-version' | 'no-package' | 'error'> => {
    const r = await get(net, `https://registry.npmjs.org/${npmPath(name)}/${encodeURIComponent(v)}`, `npm ${name}`);
    if (!r) return 'error';
    if (r.status === 404) return /version not found/i.test(r.body) ? 'no-version' : 'no-package';
    if (r.status !== 200) {
      net.budget.incomplete.add(`npm ${name}: HTTP ${r.status}`);
      return 'error';
    }
    try {
      const j = JSON.parse(r.body);
      const ver = String(j.version ?? v);
      const vf: VersionFacts = {
        deprecated: typeof j.deprecated === 'string' && j.deprecated ? j.deprecated.slice(0, 300) : null,
        installScript: !!(
          j.hasInstallScript ||
          INSTALL_SCRIPTS.some(s => typeof j.scripts?.[s] === 'string') ||
          j.gypfile
        ),
      };
      facts.versions![ver] = vf;
      if (v === 'latest') facts.latest = ver;
      if (/-security$/.test(ver) && /security holding package/i.test(String(j.description ?? '')))
        facts.securityHolder = true;
      return 'ok';
    } catch {
      return 'error';
    }
  };
  let res = await one(version ?? 'latest');
  if (res === 'no-version' && version) {
    facts.versions![version] = { missing: true };
    res = await one('latest');
  }
  facts.status = res === 'ok' ? 'found' : res === 'no-package' ? 'missing' : res === 'no-version' ? 'found' : 'error';
  if (facts.status !== 'error') store(net, key, facts, facts.status === 'missing' ? TTL.missing : TTL.found);
  return facts;
}

/** npm: is the scope registered, and does it publish any public package? */
export async function npmScope(net: Net, scope: string): Promise<PackageFacts['scope']> {
  const key = `npm:scope:${scope}`;
  const hit = cached<PackageFacts['scope']>(net, key);
  if (hit) return hit;
  const r = await get(
    net,
    `https://registry.npmjs.org/-/org/${encodeURIComponent(scope.replace(/^@/, ''))}/package`,
    `npm scope ${scope}`,
  );
  if (!r) return { status: 'error', hasPublicPackages: false };
  let out: PackageFacts['scope'];
  if (r.status === 404) out = { status: 'missing', hasPublicPackages: false };
  else if (r.status === 200) {
    try {
      const j = JSON.parse(r.body);
      out = { status: 'found', hasPublicPackages: Object.keys(j ?? {}).some(k => k.startsWith(scope + '/')) };
    } catch {
      out = { status: 'error', hasPublicPackages: false };
    }
  } else out = { status: 'error', hasPublicPackages: false };
  if (out!.status !== 'error') store(net, key, out, out!.status === 'missing' ? TTL.missing : TTL.found);
  return out;
}

/** npm weekly downloads; unscoped names in bulk (128 per request), scoped names one by one. */
export async function npmDownloads(net: Net, names: string[]): Promise<Map<string, number | null>> {
  const out = new Map<string, number | null>();
  const need: string[] = [];
  for (const n of names) {
    const c = cached<{ d: number | null }>(net, `npm:dl:${n}`);
    if (c) out.set(n, c.d);
    else need.push(n);
  }
  const unscoped = need.filter(n => !n.startsWith('@'));
  const scoped = need.filter(n => n.startsWith('@'));
  const chunks: string[][] = [];
  for (let i = 0; i < unscoped.length; i += 128) chunks.push(unscoped.slice(i, i + 128));
  const parseOne = (j: any): number | null => (j && typeof j.downloads === 'number' ? j.downloads : null);
  await pool(chunks, 4, async chunk => {
    const r = await get(
      net,
      `https://api.npmjs.org/downloads/point/last-week/${chunk.map(encodeURIComponent).join(',')}`,
      'npm downloads',
    );
    if (!r) return;
    let j: any = null;
    try {
      j = JSON.parse(r.body);
    } catch {
      return;
    }
    for (const n of chunk) {
      const d =
        chunk.length === 1
          ? r.status === 404
            ? 0
            : parseOne(j)
          : j && n in j
            ? j[n] === null
              ? 0
              : parseOne(j[n])
            : null;
      out.set(n, d);
      if (d !== null) store(net, `npm:dl:${n}`, { d }, TTL.found);
    }
  });
  await pool(scoped, 8, async n => {
    const r = await get(net, `https://api.npmjs.org/downloads/point/last-week/${n}`, 'npm downloads');
    if (!r) return;
    let d: number | null = null;
    try {
      d = r.status === 404 ? 0 : parseOne(JSON.parse(r.body));
    } catch {
      d = null;
    }
    out.set(n, d);
    if (d !== null) store(net, `npm:dl:${n}`, { d }, TTL.found);
  });
  return out;
}

/** deps.dev: publish dates of specific versions in one request. */
export async function versionDates(
  net: Net,
  items: Array<{ eco: Ecosystem; name: string; version: string }>,
): Promise<Map<string, string | null>> {
  const out = new Map<string, string | null>();
  const need: typeof items = [];
  for (const it of items) {
    const k = `dd:v:${it.eco}:${it.name}@${it.version}`;
    const c = cached<{ p: string | null }>(net, k);
    if (c) out.set(`${it.eco}:${it.name}@${it.version}`, c.p);
    else need.push(it);
  }
  for (let i = 0; i < need.length; i += 500) {
    const chunk = need.slice(i, i + 500);
    let token: string | null = null;
    for (let page = 0; page < 10; page++) {
      const body = JSON.stringify({
        requests: chunk.map(it => ({
          versionKey: { system: it.eco === 'npm' ? 'NPM' : 'PYPI', name: it.name, version: it.version },
        })),
        ...(token ? { pageToken: token } : {}),
      });
      const r = await get(net, 'https://api.deps.dev/v3alpha/versionbatch', 'deps.dev versions', {
        method: 'POST',
        body,
        headers: { 'content-type': 'application/json' },
      });
      if (!r || r.status !== 200) {
        if (r) net.budget.incomplete.add(`deps.dev versions: HTTP ${r.status}`);
        break;
      }
      let j: any;
      try {
        j = JSON.parse(r.body);
      } catch {
        break;
      }
      for (const resp of j.responses ?? []) {
        const vk = resp?.request?.versionKey;
        if (!vk) continue;
        const eco: Ecosystem = vk.system === 'NPM' ? 'npm' : 'pypi';
        const p = typeof resp.version?.publishedAt === 'string' ? resp.version.publishedAt : null;
        out.set(`${eco}:${vk.name}@${vk.version}`, p);
        // "no record" is not cached long: deps.dev may simply not have caught up yet
        store(net, `dd:v:${eco}:${vk.name}@${vk.version}`, { p }, p ? TTL.found : TTL.missing);
      }
      token = typeof j.nextPageToken === 'string' && j.nextPageToken ? j.nextPageToken : null;
      if (!token) break;
    }
  }
  return out;
}

/** deps.dev: first publication date of a package. */
export async function firstPublished(net: Net, eco: Ecosystem, name: string): Promise<string | null | undefined> {
  const key = `dd:p:${eco}:${name}`;
  const c = cached<{ p: string | null }>(net, key);
  if (c) return c.p;
  const r = await get(
    net,
    `https://api.deps.dev/v3/systems/${eco === 'npm' ? 'npm' : 'pypi'}/packages/${encodeURIComponent(name)}`,
    `deps.dev ${name}`,
  );
  if (!r) return undefined;
  if (r.status === 404) {
    store(net, key, { p: null }, TTL.missing);
    return null;
  }
  if (r.status !== 200) return undefined;
  try {
    const j = JSON.parse(r.body);
    let min: string | null = null;
    for (const v of j.versions ?? [])
      if (typeof v.publishedAt === 'string' && (!min || v.publishedAt < min)) min = v.publishedAt;
    store(net, key, { p: min }, TTL.found);
    return min;
  } catch {
    return undefined;
  }
}

/** PyPI: existence, first upload, the version's upload time and yanked state, latest version. */
export async function pypiFacts(net: Net, name: string, version: string | null): Promise<PackageFacts> {
  const key = `pypi:doc:${name}@${version ?? ''}`;
  const hit = cached<PackageFacts>(net, key);
  if (hit) return hit;
  const facts: PackageFacts = { ecosystem: 'pypi', name, status: 'error', versions: {} };
  const r = await get(net, `https://pypi.org/pypi/${encodeURIComponent(name)}/json`, `PyPI ${name}`);
  if (!r) return facts;
  if (r.status === 404) facts.status = 'missing';
  else if (r.status === 200) {
    try {
      const j = JSON.parse(r.body);
      facts.status = 'found';
      facts.latest = typeof j.info?.version === 'string' ? j.info.version : null;
      let created: string | null = null;
      const releases = (j.releases ?? {}) as Record<string, any[]>;
      for (const files of Object.values(releases))
        for (const f of files ?? []) {
          const t = f?.upload_time_iso_8601;
          if (typeof t === 'string' && (!created || t < created)) created = t;
        }
      facts.created = created;
      const want = version ?? facts.latest;
      if (want) {
        const files = releases[want];
        if (!files) facts.versions![want] = { missing: true };
        else {
          let pub: string | null = null;
          for (const f of files) {
            const t = f?.upload_time_iso_8601;
            if (typeof t === 'string' && (!pub || t < pub)) pub = t;
          }
          facts.versions![want] = {
            published: pub,
            yanked: files.length > 0 && files.every(f => f?.yanked === true),
            installScript: null,
          };
        }
      }
    } catch {
      facts.status = 'error';
    }
  } else net.budget.incomplete.add(`PyPI ${name}: HTTP ${r.status}`);
  if (facts.status !== 'error') store(net, key, facts, facts.status === 'missing' ? TTL.missing : TTL.found);
  return facts;
}

const OSV_ECO: Record<Ecosystem, string> = { npm: 'npm', pypi: 'PyPI' };

/** OSV: advisory ids per (package, version); a null version asks for every advisory of the package. */
export async function osvIds(
  net: Net,
  items: Array<{ eco: Ecosystem; name: string; version: string | null }>,
): Promise<Map<string, string[] | null>> {
  const out = new Map<string, string[] | null>();
  const need: typeof items = [];
  const k = (it: { eco: Ecosystem; name: string; version: string | null }) =>
    `${it.eco}:${it.name}@${it.version ?? ''}`;
  for (const it of items) {
    const c = cached<{ ids: string[] }>(net, 'osv:q:' + k(it));
    if (c) out.set(k(it), c.ids);
    else need.push(it);
  }
  const chunks: Array<typeof items> = [];
  for (let i = 0; i < need.length; i += 1000) chunks.push(need.slice(i, i + 1000));
  await pool(chunks, 2, async chunk => {
    const body = JSON.stringify({
      queries: chunk.map(it => ({
        package: { name: it.name, ecosystem: OSV_ECO[it.eco] },
        ...(it.version ? { version: it.version } : {}),
      })),
    });
    const r = await get(net, 'https://api.osv.dev/v1/querybatch', 'OSV', {
      method: 'POST',
      body,
      headers: { 'content-type': 'application/json' },
    });
    if (!r || r.status !== 200) {
      if (r) net.budget.incomplete.add(`OSV: HTTP ${r.status}`);
      for (const it of chunk) out.set(k(it), null);
      return;
    }
    let j: any;
    try {
      j = JSON.parse(r.body);
    } catch {
      for (const it of chunk) out.set(k(it), null);
      return;
    }
    chunk.forEach((it, i) => {
      const res = j.results?.[i] ?? {};
      const ids = (res.vulns ?? []).map((v: any) => String(v.id));
      // more than one page of advisories for one package is rare; note it rather than follow it
      if (res.next_page_token) net.budget.incomplete.add(`OSV: more advisories for ${it.name} than one page`);
      out.set(k(it), ids);
      store(net, 'osv:q:' + k(it), { ids }, TTL.advisories);
    });
  });
  return out;
}

/** OSV advisory details, judged for one package and version. */
export async function osvDetails(net: Net, ids: string[]): Promise<Map<string, any>> {
  const out = new Map<string, any>();
  const need: string[] = [];
  for (const id of ids) {
    const c = cached<any>(net, 'osv:v:' + id);
    if (c) out.set(id, c);
    else need.push(id);
  }
  await pool(need, 8, async id => {
    // malware ids need no details to be judged; fetch them anyway for the summary when time allows
    const r = await get(net, `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, `OSV ${id}`);
    if (!r || r.status !== 200) return;
    try {
      const j = JSON.parse(r.body);
      const lean = {
        id: j.id,
        summary: String(j.summary ?? j.details ?? '').slice(0, 200),
        aliases: j.aliases ?? [],
        severity: j.severity ?? [],
        affected: (j.affected ?? []).map((a: any) => ({ package: a.package, ranges: a.ranges })),
        ds: { severity: j.database_specific?.severity ?? null, cwe_ids: j.database_specific?.cwe_ids ?? [] },
      };
      out.set(id, lean);
      store(net, 'osv:v:' + id, lean, TTL.advisories);
    } catch {
      /* skip */
    }
  });
  return out;
}

export function judgeAdvisory(id: string, d: any, eco: Ecosystem, name: string, version: string | null): Advisory {
  const malware =
    /^MAL-/.test(id) ||
    (d?.aliases ?? []).some((a: string) => /^MAL-/.test(a)) ||
    (d?.ds?.cwe_ids ?? []).includes('CWE-506') ||
    /\b(is )?malware\b|malicious (code|package)/i.test(String(d?.summary ?? ''));
  let score: number | null = null;
  for (const s of d?.severity ?? [])
    if (s?.type === 'CVSS_V3') {
      const x = cvss3Score(String(s.score));
      if (x !== null) score = Math.max(score ?? 0, x);
    }
  if (score === null) score = labelScore(d?.ds?.severity);
  let fixed: string | null = null;
  const norm = (n: string) => (eco === 'pypi' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n);
  for (const a of d?.affected ?? []) {
    if (a?.package?.ecosystem !== OSV_ECO[eco] || norm(String(a.package.name)) !== norm(name)) continue;
    for (const rg of a.ranges ?? [])
      for (const ev of rg.events ?? []) {
        if (typeof ev.fixed !== 'string') continue;
        if (version && compareVersions(ev.fixed, version) <= 0) continue;
        if (!fixed || compareVersions(ev.fixed, fixed) < 0) fixed = ev.fixed;
      }
  }
  const severity =
    score === null ? null : score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  return {
    id,
    aliases: d?.aliases ?? [],
    summary: String(d?.summary ?? (malware ? 'Malicious package' : '')).slice(0, 200),
    malware,
    score,
    severity,
    fixed,
  };
}
