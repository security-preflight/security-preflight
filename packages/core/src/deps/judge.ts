// One place that decides what is wrong with a dependency. The DEP rules turn hits into findings;
// the packages command turns them into a block / caution / ok verdict per package.
import type { Severity } from '../schema/types';
import type { Advisory, DepData, DepDecl } from './types';
import { advKey, factKey } from './types';
import { closestReal, knownToolFor, lookalikeOf, popularRank } from './lookalike';
import { compareVersions } from './score';
import { PRODUCT } from '../product';
import { plural } from '../util/plural';

export type DepRuleId =
  'DEP001' | 'DEP002' | 'DEP003' | 'DEP004' | 'DEP005' | 'DEP006' | 'DEP008' | 'DEP009' | 'DEP010' | 'DEP011';

export interface DepHit {
  rule: DepRuleId;
  severity: Severity;
  status: 'confirmed' | 'needs_review';
  title: string;
  /** One line on why, specific to this package. */
  reason: string;
  /** For a missing or look-alike name: the real package it is probably meant to be. */
  closest?: string | null;
  advisories?: Advisory[];
  /** DEP004: a recently first-published package, or a new version of an older package. */
  kind?: 'new_package' | 'new_version';
}

export const NEW_PACKAGE_DAYS = 30;
export const NEW_VERSION_HOURS = 72;
export const INSTALL_SCRIPT_DAYS = 90;
export const INSTALL_SCRIPT_DOWNLOADS = 1000;
export const CVSS_THRESHOLD = 7;

const DAY = 86400_000;

export function registryName(d: DepDecl): string {
  return d.ecosystem === 'npm' ? 'npm' : 'PyPI';
}

function label(d: DepDecl): string {
  return `${d.name}${d.version ? '@' + d.version : ''}`;
}

/**
 * Built-in test names: a harmless standard target, answered without any network call, on npm and PyPI alike.
 * `-test-missing` always "does not exist" (DEP001), `-test-malware` always "known malware" (DEP002). Every message says
 * it is a test entry, so nobody mistakes the verdict for a real incident.
 */
export const TEST_NAMES: Record<string, 'missing' | 'malware'> = {
  [`${PRODUCT.name}-test-missing`]: 'missing',
  [`${PRODUCT.name}-test-malware`]: 'malware',
};
export const TEST_LABEL = `TEST ENTRY, not a real incident: ${PRODUCT.displayName} answers this built-in test name the same way everywhere, to show the check works`;

export function testNameKind(name: string): 'missing' | 'malware' | null {
  return TEST_NAMES[name.toLowerCase().replace(/[-_.]+/g, '-')] ?? null;
}

function testHit(d: DepDecl, kind: 'missing' | 'malware'): DepHit {
  const reg = registryName(d);
  return kind === 'missing'
    ? {
        rule: 'DEP001',
        severity: 'critical',
        status: 'confirmed',
        title: `${d.name} does not exist on ${reg} (test entry)`,
        reason: TEST_LABEL,
        closest: null,
      }
    : {
        rule: 'DEP002',
        severity: 'critical',
        status: 'confirmed',
        title: `${d.name} is a known malicious package (test entry)`,
        reason: TEST_LABEL,
        closest: null,
        advisories: [],
      };
}

/** Hits for one dependency. Direct dependencies get every rule; transitive ones only DEP002 and DEP003. */
export function judgeDecl(d: DepDecl, data: DepData, now: Date): DepHit[] {
  if (d.kind !== 'registry') return [];
  const test = testNameKind(d.name);
  if (test) return [testHit(d, test)];
  const hits: DepHit[] = [];
  const f = data.facts[factKey(d.ecosystem, d.name)];
  const reg = registryName(d);
  const scoped = d.ecosystem === 'npm' && d.name.startsWith('@');

  // advisories: malware (any version) and vulnerabilities (the resolved version)
  // advisories are judged for one concrete version: the resolved one, or the latest for an unpinned name
  const judged = d.version ?? (d.direct ? (f?.latest ?? null) : null);
  const advs = judged ? (data.advisories[advKey(d.ecosystem, d.name, judged)] ?? []) : [];
  const mal = advs.filter(a => a.malware);
  if (mal.length || f?.securityHolder) {
    const ids = [...new Set(mal.map(a => a.id))];
    hits.push({
      rule: 'DEP002',
      severity: 'critical',
      status: 'confirmed',
      title: `${d.name} is a known malicious package`,
      reason: ids.length
        ? `malware advisory ${ids.slice(0, 3).join(', ')}${mal[0]?.summary ? `: ${mal[0].summary}` : ''}`
        : `${reg} replaced ${d.name} with a security placeholder (the original was removed as malicious)`,
      advisories: mal,
      closest: closestReal(d.ecosystem, d.name),
    });
  }
  if (judged) {
    const vulns = advs.filter(a => !a.malware && a.score !== null && a.score >= CVSS_THRESHOLD);
    if (vulns.length) {
      const worst = Math.max(...vulns.map(v => v.score!));
      const fixes = vulns.map(v => v.fixed).filter((x): x is string => !!x);
      const fix = fixes.length ? fixes.reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b)) : null;
      // A package installed only for development (devDependencies, or dev: true in the lockfile)
      // runs on developer machines and CI, not in the deployed app. It is reported at medium so it does not block a deploy.
      const devOnly = d.dev;
      hits.push({
        rule: 'DEP003',
        severity: devOnly ? 'medium' : worst >= 9 ? 'critical' : 'high',
        status: 'confirmed',
        title: `${label({ ...d, version: judged })} has ${vulns.length} known vulnerabilit${vulns.length > 1 ? 'ies' : 'y'} (CVSS up to ${worst.toFixed(1)})${devOnly ? ', development only' : ''}`,
        reason: `${vulns
          .slice(0, 3)
          .map(v => `${v.id}${v.summary ? ' ' + v.summary.slice(0, 60) : ''}`)
          .join(
            '; ',
          )}${fix ? `; fixed in ${fix}` : '; no fixed version published'}${devOnly ? '; installed for development only, so it does not ship with the app' : ''}`,
        advisories: vulns,
      });
    }
  }
  if (!d.direct || !f) return hits;

  if (f.status === 'missing') {
    if (d.privateRegistry) return hits;
    if (d.mixedRegistry) {
      hits.push({
        rule: 'DEP009',
        severity: 'high',
        status: 'needs_review',
        title: `${d.name} is not on public ${reg}, which is consulted alongside ${d.mixedRegistry}`,
        reason: `the package manager also searches the public ${reg}; whoever registers ${d.name} there first can be installed instead of the internal package`,
      });
      return hits;
    }
    const closest = closestReal(d.ecosystem, d.name);
    if (scoped) {
      const scope = d.name.split('/')[0];
      const s = f.scope;
      if (s?.status === 'missing')
        hits.push({
          rule: 'DEP010',
          severity: 'critical',
          status: 'confirmed',
          title: `${d.name} does not exist and the scope ${scope} is unclaimed on npm`,
          reason: `nobody owns ${scope}: anyone can register it and publish ${d.name}. The name is likely hallucinated; an attacker who registers it runs code at install (slopsquatting)`,
          closest,
        });
      else if (s?.status === 'found')
        hits.push({
          rule: 'DEP010',
          severity: s.hasPublicPackages ? 'high' : 'critical',
          status: s.hasPublicPackages ? 'confirmed' : 'needs_review',
          title: `${d.name} does not exist on npm`,
          reason: s.hasPublicPackages
            ? `${scope} is a registered scope with public packages, but not this one: the install fails (only ${scope} members could publish it)`
            : `${scope} is registered but publishes nothing public: ${d.name} may be a private package of that organisation, or a hallucinated name`,
          closest,
        });
      else
        hits.push({
          rule: 'DEP010',
          severity: 'critical',
          status: 'confirmed',
          title: `${d.name} does not exist on npm`,
          reason: `the scope could not be checked`,
          closest,
        });
    } else {
      hits.push({
        rule: 'DEP001',
        severity: 'critical',
        status: 'confirmed',
        title: `${d.name} does not exist on ${reg}`,
        reason: `likely a hallucinated package name. An attacker can register it and run code at install (slopsquatting)${closest ? `. Did you mean ${closest}?` : ''}`,
        closest,
      });
    }
    return hits;
  }
  if (f.status !== 'found') return hits;

  const ver = d.version ?? f.latest ?? null;
  const vf = ver ? f.versions?.[ver] : undefined;
  const created = f.created ? new Date(f.created) : null;
  const ageDays = created ? (now.getTime() - created.getTime()) / DAY : null;

  // DEP004: very new package or version
  if (ageDays !== null && ageDays < NEW_PACKAGE_DAYS) {
    hits.push({
      rule: 'DEP004',
      severity: 'medium',
      status: 'confirmed',
      kind: 'new_package',
      title: `${d.name} was first published ${plural(Math.max(0, Math.floor(ageDays)), 'day')} ago`,
      reason: `packages first published less than ${NEW_PACKAGE_DAYS} days ago are held back: a new package has no track record, and most malicious packages are removed within days`,
    });
  } else if (vf?.published) {
    const hours = (now.getTime() - new Date(vf.published).getTime()) / 3600_000;
    if (hours >= 0 && hours < NEW_VERSION_HOURS)
      hits.push({
        rule: 'DEP004',
        severity: 'medium',
        status: 'confirmed',
        kind: 'new_version',
        title: `${label({ ...d, version: ver })} was published ${plural(Math.floor(hours), 'hour')} ago`,
        reason: `versions younger than ${NEW_VERSION_HOURS} hours are held back (a release cooldown), because most malicious releases are removed within days; install an older version or wait`,
      });
  } else if (
    vf &&
    vf.published === null &&
    d.version &&
    popularRank(d.ecosystem, d.name) === null &&
    f.created === undefined
  ) {
    hits.push({
      rule: 'DEP004',
      severity: 'medium',
      status: 'needs_review',
      kind: 'new_version',
      title: `${label(d)} is too new for deps.dev to have a record`,
      reason: `the registry has this version but deps.dev does not yet, which usually means it is a newly published version inside the ${NEW_VERSION_HOURS}-hour release cooldown`,
    });
  }

  // DEP005: possible typosquat of a popular package
  const la = lookalikeOf(d.ecosystem, d.name);
  if (la) {
    const dl = f.weeklyDownloads,
      odl = data.facts[factKey(d.ecosystem, la.original)]?.weeklyDownloads;
    const farLess = dl === null || dl === undefined || odl === null || odl === undefined ? true : dl * 100 < odl;
    if (farLess)
      hits.push({
        rule: 'DEP005',
        severity: 'high',
        status: 'needs_review',
        title: `${d.name} is a possible typosquat of ${la.original}`,
        reason: `${la.how} from ${la.original} (top ${la.rank} on ${reg})${dl !== null && dl !== undefined ? `; ${dl.toLocaleString('en-US')} downloads a week${odl ? ` against ${odl.toLocaleString('en-US')}` : ''}` : ''}`,
        closest: la.original,
      });
  }

  // DEP006: install scripts on a young or little-used package
  if (vf?.installScript) {
    const young = ageDays !== null && ageDays < INSTALL_SCRIPT_DAYS;
    const rare = typeof f.weeklyDownloads === 'number' && f.weeklyDownloads < INSTALL_SCRIPT_DOWNLOADS;
    if (young || rare)
      hits.push({
        rule: 'DEP006',
        severity: 'medium',
        status: 'confirmed',
        title: `${label({ ...d, version: ver })} runs install scripts and is ${young ? `${plural(Math.floor(ageDays!), 'day')} old` : `little used (${plural(f.weeklyDownloads!, 'download')} a week)`}`,
        reason: `install scripts run with your user's rights on every install, before any code review; safer: install with scripts switched off (npm, pnpm, Bun and Yarn 1: --ignore-scripts; Yarn 2 and later: --mode=skip-build)`,
      });
  }

  // DEP008: deprecated or yanked
  if (vf?.deprecated)
    hits.push({
      rule: 'DEP008',
      severity: 'low',
      status: 'confirmed',
      title: `${label({ ...d, version: ver })} is deprecated`,
      reason: `deprecation message: ${vf.deprecated.slice(0, 160)}`,
    });
  else if (vf?.yanked)
    hits.push({
      rule: 'DEP008',
      severity: 'low',
      status: 'confirmed',
      title: `${label({ ...d, version: ver })} was yanked from PyPI`,
      reason: `the maintainers withdrew this release`,
    });

  // DEP011: name of a well-known tool from another project
  const tool = knownToolFor(d.ecosystem, d.name);
  if (tool)
    hits.push({
      rule: 'DEP011',
      severity: 'high',
      status: 'needs_review',
      title: `${d.name} on ${reg} is not ${tool.project}`,
      reason: `${tool.project} is distributed as ${tool.home}; the ${reg} package of that name belongs to someone else`,
    });

  return hits;
}

export type PackageVerdict = 'block' | 'caution' | 'ok' | 'unknown';

/** block: does not exist, or known malware. caution: any other DEP hit. unknown: lookups failed. */
export function verdictFor(hits: DepHit[], lookedUp: boolean): PackageVerdict {
  if (hits.some(h => h.rule === 'DEP002' || ((h.rule === 'DEP001' || h.rule === 'DEP010') && h.status === 'confirmed')))
    return 'block';
  if (hits.length) return 'caution';
  return lookedUp ? 'ok' : 'unknown';
}
