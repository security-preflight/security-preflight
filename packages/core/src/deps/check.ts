// Dependency check: inventory, registry and advisory lookups within a time budget, then the per-package judgement.
// Names served by a configured private registry are never sent to public services (that would leak internal names).
import type { FileSource } from '../project/source';
import type { DependencyReport } from '../schema/types';
import type { Advisory, DepCache, DepData, DepDecl, DepInventory, Ecosystem, FetchLike, PackageFacts } from './types';
import { advKey, factKey } from './types';
import { collectInventory } from './manifests';
import {
  Budget,
  firstPublished,
  judgeAdvisory,
  npmDownloads,
  npmScope,
  npmVersion,
  osvDetails,
  osvIds,
  pool,
  pypiFacts,
  versionDates,
  type Net,
} from './clients';
import { judgeDecl, testNameKind, verdictFor } from './judge';
import { lookalikeOf } from './lookalike';

export interface CheckOptions {
  /** null = offline: inventory and offline rules only. */
  fetch: FetchLike | null;
  cache: DepCache | null;
  budgetMs: number;
  concurrency?: number;
  now?: Date;
  /** Why the check is offline, for the report. */
  offlineNote?: string;
}

/** Packages under this many weekly downloads get a first-publication lookup (DEP004); popular ones are not new. */
const CREATED_LOOKUP_BELOW = 10_000;

export async function checkDependencies(source: FileSource, opts: CheckOptions): Promise<DepData> {
  return lookupDependencies(collectInventory(source), opts);
}

/** Built-in test names are answered locally and never sent anywhere. */
function lookable(d: DepDecl): boolean {
  return d.kind === 'registry' && !d.privateRegistry && !testNameKind(d.name);
}

export async function lookupDependencies(inv: DepInventory, opts: CheckOptions): Promise<DepData> {
  const t0 = Date.now();
  const now = opts.now ?? new Date();
  const data: DepData = {
    inventory: inv,
    facts: {},
    advisories: {},
    report: { status: 'skipped', manifests: inv.manifests, packages: 0, direct: 0, block: 0, caution: 0 },
  };
  const unique = new Set(
    inv.decls.filter(d => d.kind === 'registry').map(d => `${d.ecosystem}:${d.name}@${d.version ?? ''}`),
  );
  data.report.packages = unique.size;
  data.report.direct = new Set(
    inv.decls.filter(d => d.direct && d.kind === 'registry').map(d => `${d.ecosystem}:${d.name}`),
  ).size;
  if (!opts.fetch) {
    data.report.note = `network off${opts.offlineNote ? ` (${opts.offlineNote})` : ''}: registry and advisory checks skipped`;
    if (!inv.decls.length) delete data.report.note;
    data.report.ms = Date.now() - t0;
    return data;
  }
  if (!inv.decls.length) {
    data.report.status = 'complete';
    data.report.ms = Date.now() - t0;
    return data;
  }
  const budget = new Budget(opts.budgetMs, 6000, opts.concurrency ?? 8);
  const net: Net = { fetch: opts.fetch, cache: opts.cache, budget };

  const direct = new Map<string, DepDecl>();
  for (const d of inv.decls)
    if (d.direct && lookable(d)) {
      const k = factKey(d.ecosystem, d.name) + '@' + (d.version ?? '');
      if (!direct.has(k)) direct.set(k, d);
    }
  const directList = [...direct.values()];
  const osvItems = new Map<string, { eco: Ecosystem; name: string; version: string | null }>();
  // OSV is always asked about a concrete version: a version-less query returns advisories for every version ever
  // affected, such as one hijacked release of a popular package, which says nothing about the version in use.
  // Unpinned direct packages are asked about their latest version once it is known (phase 2).
  for (const d of inv.decls)
    if (lookable(d) && d.version)
      osvItems.set(advKey(d.ecosystem, d.name, d.version), { eco: d.ecosystem, name: d.name, version: d.version });

  const npmNames = [...new Set(directList.filter(d => d.ecosystem === 'npm').map(d => d.name))];
  const originals = new Set<string>();
  for (const n of npmNames) {
    const la = lookalikeOf('npm', n);
    if (la) originals.add(la.original);
  }

  // phase 1: package documents, advisory ids and download counts, side by side
  const setFacts = (f: PackageFacts) => {
    const k = factKey(f.ecosystem, f.name);
    const cur = data.facts[k];
    if (!cur) {
      data.facts[k] = f;
      return;
    }
    cur.versions = { ...(cur.versions ?? {}), ...(f.versions ?? {}) };
    if (cur.status === 'error') cur.status = f.status;
    cur.latest = cur.latest ?? f.latest;
    cur.securityHolder = cur.securityHolder || f.securityHolder;
    if (f.created !== undefined) cur.created = f.created;
  };
  const [, , ids, downloads] = await Promise.all([
    pool(
      directList.filter(d => d.ecosystem === 'npm'),
      8,
      async d => setFacts(await npmVersion(net, d.name, d.version)),
    ),
    pool(
      directList.filter(d => d.ecosystem === 'pypi'),
      8,
      async d => setFacts(await pypiFacts(net, d.name, d.version)),
    ),
    osvIds(net, [...osvItems.values()]),
    npmDownloads(net, [
      ...new Set([...npmNames.filter(n => !n.startsWith('@')), ...[...originals].filter(n => !n.startsWith('@'))]),
    ]),
  ]);
  for (const [n, dl] of downloads) {
    const k = factKey('npm', n);
    if (data.facts[k]) data.facts[k].weeklyDownloads = dl;
    else if (originals.has(n)) data.facts[k] = { ecosystem: 'npm', name: n, status: 'found', weeklyDownloads: dl };
  }

  // phase 2: scopes of missing names, publish dates, first publication of little-used packages, advisory details
  const missingScoped = [
    ...new Set(
      directList
        .filter(
          d =>
            d.ecosystem === 'npm' && d.name.startsWith('@') && data.facts[factKey('npm', d.name)]?.status === 'missing',
        )
        .map(d => d.name.split('/')[0]),
    ),
  ];
  const allIds = new Set<string>();
  for (const v of ids.values()) for (const id of v ?? []) allIds.add(id);
  const dateItems: Array<{ eco: Ecosystem; name: string; version: string }> = [];
  for (const d of directList) {
    const f = data.facts[factKey(d.ecosystem, d.name)];
    const ver = d.version ?? f?.latest;
    if (d.ecosystem === 'npm' && f?.status === 'found' && ver && !f.versions?.[ver]?.missing)
      dateItems.push({ eco: 'npm', name: d.name, version: ver });
  }
  const needCreated = directList.filter(d => {
    const f = data.facts[factKey(d.ecosystem, d.name)];
    return (
      d.ecosystem === 'npm' &&
      f?.status === 'found' &&
      !(typeof f.weeklyDownloads === 'number' && f.weeklyDownloads >= CREATED_LOOKUP_BELOW)
    );
  });
  const scopedForDownloads = directList
    .filter(
      d =>
        d.ecosystem === 'npm' &&
        d.name.startsWith('@') &&
        data.facts[factKey('npm', d.name)]?.status === 'found' &&
        Object.values(data.facts[factKey('npm', d.name)]?.versions ?? {}).some(v => v.installScript),
    )
    .map(d => d.name);
  const latestItems = directList
    .filter(d => !d.version && data.facts[factKey(d.ecosystem, d.name)]?.latest)
    .map(d => ({ eco: d.ecosystem, name: d.name, version: data.facts[factKey(d.ecosystem, d.name)].latest! }));
  const [scopes, dates, , latestIds, scopedDl] = await Promise.all([
    Promise.all(missingScoped.map(async s => [s, await npmScope(net, s)] as const)),
    versionDates(net, dateItems),
    pool([...new Set(needCreated.map(d => d.name))], 8, async n => {
      const c = await firstPublished(net, 'npm', n);
      if (c !== undefined) data.facts[factKey('npm', n)].created = c;
    }),
    osvIds(net, latestItems),
    npmDownloads(net, scopedForDownloads),
  ]);
  for (const [k, v] of latestIds) {
    ids.set(k, v);
    for (const id of v ?? []) allIds.add(id);
  }
  const details = await osvDetails(net, [...allIds]);
  for (const [n, dl] of scopedDl) if (data.facts[factKey('npm', n)]) data.facts[factKey('npm', n)].weeklyDownloads = dl;
  const scopeMap = new Map(scopes);
  for (const d of directList) {
    const f = data.facts[factKey(d.ecosystem, d.name)];
    if (!f) continue;
    if (d.ecosystem === 'npm' && d.name.startsWith('@') && f.status === 'missing')
      f.scope = scopeMap.get(d.name.split('/')[0]) ?? null;
    const ver = d.version ?? f.latest;
    if (d.ecosystem === 'npm' && ver && dates.has(`npm:${d.name}@${ver}`)) {
      f.versions = f.versions ?? {};
      f.versions[ver] = { ...(f.versions[ver] ?? {}), published: dates.get(`npm:${d.name}@${ver}`) ?? null };
    }
  }
  for (const [key, list] of ids) {
    if (list === null) continue;
    const at = key.lastIndexOf('@');
    const [eco, name] = [key.slice(0, key.indexOf(':')) as Ecosystem, key.slice(key.indexOf(':') + 1, at)];
    const version = key.slice(at + 1) || null;
    const advs: Advisory[] = [];
    const seenAlias = new Set<string>();
    for (const id of list) {
      const a = judgeAdvisory(id, details.get(id) ?? null, eco, name, version);
      // one advisory per CVE/GHSA family
      if ([a.id, ...a.aliases].some(x => seenAlias.has(x))) continue;
      [a.id, ...a.aliases].forEach(x => seenAlias.add(x));
      if (!details.has(id) && !a.malware) {
        budget.incomplete.add(`OSV ${id}: details not fetched`);
        continue;
      }
      advs.push(a);
    }
    data.advisories[key] = advs;
  }

  // report
  const rep: DependencyReport = data.report;
  rep.status = budget.incomplete.size ? 'incomplete' : 'complete';
  if (budget.incomplete.size)
    rep.note =
      [...budget.incomplete].slice(0, 3).join('; ') +
      (budget.incomplete.size > 3 ? ` (+${budget.incomplete.size - 3} more)` : '');
  const seenPkg = new Map<string, string>();
  for (const d of inv.decls) {
    const hits = judgeDecl(d, data, now);
    const v = verdictFor(hits, true);
    const k = `${d.ecosystem}:${d.name}@${d.version ?? ''}`;
    const prev = seenPkg.get(k);
    if (v === 'block' || (v === 'caution' && prev !== 'block')) seenPkg.set(k, v);
  }
  rep.block = [...seenPkg.values()].filter(v => v === 'block').length;
  rep.caution = [...seenPkg.values()].filter(v => v === 'caution').length;
  rep.ms = Date.now() - t0;
  return data;
}
