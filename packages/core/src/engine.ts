// The scan: context, surface, rules, suppression, grouping, ids, verdict.
import { PRODUCT } from './product';
import { plural } from './util/plural';
import { ScanContext, type RawFinding } from './context';
import type { FileSource } from './project/source';
import type { Finding, Report, Severity, Summary, SurfaceEntry, Verdict } from './schema/types';
import { SEVERITIES } from './schema/types';
import { buildRoutes, exposureOf, routeId, toSurfaceEntry, WRITE_EFFECTS } from './surface/index';
import type { RouteInfo } from './surface/types';
import { ALL_RULES, PACKS } from './packs/index';
import type { Rule } from './packs/types';
import { routeText } from './packs/helpers';
import { normaliseAnchor, stableHash } from './util/hash';
import { redact } from './util/secrets';
import { stripJsonc } from './project/wrangler';
import { dirOf } from './project/detect';
import type { ScanCache } from './cache';
import { ENGINE_FINGERPRINT } from './cache';
import type { DepData } from './deps/types';

export interface IgnoreEntry {
  rule?: string;
  finding?: string;
  paths?: string[];
  reason: string;
  until?: string;
  date?: string;
  /** code_hash of the finding when it was dismissed: the dismissal lapses when that code changes. */
  code?: string;
  /** Who recorded it: agent when the gate saw the resolve command, user otherwise. */
  by?: 'agent' | 'user';
  at?: string;
}
export interface PreflightConfig {
  ignore?: IgnoreEntry[];
  failOn?: Severity;
  experimental?: string[];
  network?: boolean;
}
export interface Baseline {
  schema: string;
  findings: string[];
}

export interface ScanOptions {
  failOn?: Severity;
  strict?: boolean;
  only?: string[];
  experimental?: boolean;
  config?: PreflightConfig | null;
  baseline?: Baseline | null;
  changed?: Set<string> | null;
  surfaceFull?: boolean;
  now?: Date;
  /** Parse and result cache (the CLI keeps it in the user's cache directory). */
  cache?: ScanCache | null;
  /** Dependency data gathered before the scan (deps/check.ts); DEP rules read it. */
  deps?: DepData | null;
  /** Judge one project (its root, relative to the scan root) plus repo-scope findings. */
  project?: string | null;
}

export interface ScanResult {
  report: Report;
  ctx: ScanContext;
  routes: RouteInfo[];
  all: Finding[];
}

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function severityAtLeast(s: Severity, t: Severity): boolean {
  return SEV_RANK[s] >= SEV_RANK[t];
}

export function loadConfig(source: FileSource): PreflightConfig | null {
  const t = source.readText(PRODUCT.configFile);
  if (!t) return null;
  try {
    return JSON.parse(stripJsonc(t));
  } catch {
    return null;
  }
}

function globToRe(g: string): RegExp {
  const re = g
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\/?/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0000/g, '.*');
  return new RegExp('^' + re + '$');
}

function inlineIgnore(ctx: ScanContext, f: RawFinding): string | null {
  const lines = ctx.lines(f.file);
  for (const ln of [f.line, f.line - 1]) {
    const t = lines[ln - 1];
    if (!t) continue;
    const m = new RegExp(
      `${PRODUCT.ignoreComment}\\s+([A-Z]+[0-9]+(?:\\s*,\\s*[A-Z]+[0-9]+)*)\\s*:\\s*(\\S.*?)\\s*(\\*\\/|-->|#.*)?\\s*$`,
    ).exec(t);
    if (m && m[1].split(/\s*,\s*/).includes(f.rule) && m[2].trim()) return m[2].trim();
  }
  return null;
}

export function enabledRules(opts: ScanOptions): Rule[] {
  const only = new Set((opts.only ?? []).filter(x => /^[A-Z]+\d+$/.test(x)));
  const extra = new Set(opts.config?.experimental ?? []);
  return ALL_RULES.filter(r => {
    if (only.size && !only.has(r.id)) return false;
    if (r.experimental && !opts.experimental && !only.has(r.id) && !extra.has(r.id)) return false;
    return true;
  });
}

/** What the cached result of a scan root depends on, besides file contents. */
function resultKey(ctx: ScanContext, rules: Rule[], cache: ScanCache): string {
  const parts: string[] = [ENGINE_FINGERPRINT, rules.map(r => r.id).join(','), ctx.now.toISOString().slice(0, 10)];
  for (const f of ctx.files) parts.push(f + '\u0001' + ctx.digest(f));
  parts.push('skipped:' + ctx.source.skippedDirs().slice().sort().join(','));
  const tracked = ctx.source.trackedFiles();
  parts.push('tracked:' + (tracked ? cache.digest([...tracked].sort().join('\n')) : 'none'));
  return cache.digest(parts.join('\n'));
}

interface CachedResult {
  routes: RouteInfo[];
  raws: RawFinding[];
  errors: Array<{ file: string; message: string }>;
  parsed: number;
}

/** Raw findings and routes are cached only when no id anchor holds a secret-looking value; text fields are stored redacted. */
function cacheable(raws: RawFinding[]): RawFinding[] | null {
  const out: RawFinding[] = [];
  for (const r of raws) {
    const anchor = r.anchor ?? r.evidence;
    if (
      redact(anchor) !== anchor ||
      (r.group && redact(r.group) !== r.group) ||
      (r.codeText && redact(r.codeText) !== r.codeText)
    )
      return null;
    out.push({
      ...r,
      anchor,
      evidence: redact(r.evidence),
      title: r.title && redact(r.title),
      why: r.why && redact(r.why),
      verify: r.verify && redact(r.verify),
      review: r.review && {
        question: redact(r.review.question),
        confirm_if: redact(r.review.confirm_if),
        dismiss_if: redact(r.review.dismiss_if),
      },
    });
  }
  return out;
}

export function scan(source: FileSource, opts: ScanOptions = {}): ScanResult {
  const t0 = Date.now();
  const cache = opts.cache ?? null;
  const ctx = new ScanContext(source, opts.now ?? new Date(), cache);
  const config = opts.config === undefined ? loadConfig(source) : opts.config;
  const failOn: Severity = opts.failOn ?? config?.failOn ?? 'high';
  const rules = enabledRules({ ...opts, config });
  // DEP rules read network data that changes on its own schedule: they always run, outside the result cache.
  const codeRules = rules.filter(r => r.pack !== 'deps');
  const depRules = rules.filter(r => r.pack === 'deps');
  let routes: RouteInfo[] = [];
  let raws: RawFinding[] = [];
  let cacheState: 'off' | 'cold' | 'partial' | 'warm' = cache ? 'cold' : 'off';
  const key = cache ? resultKey(ctx, codeRules, cache) : '';
  const slot = cache ? cache.digest('result:' + source.label) : '';
  const hit = cache ? cache.getResult<CachedResult>(slot, key) : undefined;
  if (hit) {
    routes = hit.routes;
    raws = hit.raws;
    ctx.errors.push(...hit.errors);
    ctx.parsedCount = 0;
    cacheState = 'warm';
    ctx.routes = routes;
  } else {
    try {
      routes = buildRoutes(ctx);
    } catch (e: any) {
      ctx.errors.push({ file: '.', message: 'surface extraction failed: ' + String(e?.message || e).slice(0, 200) });
    }
    ctx.routes = routes;
    raws = runRules(ctx, codeRules, routes, opts.deps ?? null);
    if (cache) {
      if (ctx.modelHits > 0 || ctx.factHits > 0) cacheState = 'partial';
      const stored = cacheable(raws);
      if (stored)
        cache.setResult<CachedResult>(slot, key, {
          routes: routes.map(redactRoute),
          raws: stored,
          errors: ctx.errors.slice(0, 200),
          parsed: ctx.parsedCount,
        });
    }
  }
  if (depRules.length) raws = raws.concat(runRules(ctx, depRules, routes, opts.deps ?? null));
  cache?.flush?.();
  const findings = group(ctx, raws, rules);
  assignUnits(ctx, findings);
  const now = opts.now ?? new Date();
  const baseline = opts.baseline ? new Set(opts.baseline.findings) : null;
  const live = (config?.ignore ?? []).filter(i => i && i.reason && (!i.until || new Date(i.until) > now));
  for (const f of findings) {
    if (f.suppressed) continue;
    // A dismissal of one finding (resolve) holds while the cited code is unchanged; rule or path ignores hold always.
    const byId = live.find(i => i.finding && i.finding === f.id);
    const byRule = live.find(
      i =>
        !i.finding &&
        i.rule &&
        (i.rule === f.rule || i.rule === '*') &&
        (!i.paths?.length || i.paths.some(p => globToRe(p).test(f.location.file))),
    );
    const idOk = byId && (!byId.code || !f.code_hash || byId.code === f.code_hash) ? byId : undefined;
    if (byId && !idOk) f.dismissal_outdated = { reason: byId.reason, date: byId.date };
    const ign = idOk ?? byRule;
    if (ign) {
      f.suppressed = { reason: ign.reason, source: 'config' };
      if (ign.by) f.suppressed.by = ign.by;
      if (ign.at ?? ign.date) f.suppressed.at = ign.at ?? ign.date;
    } else if (baseline?.has(f.id)) f.suppressed = { reason: 'in baseline', source: 'baseline' };
  }
  let visible = findings;
  const unitRoot = opts.project != null ? normRoot(opts.project) : null;
  if (unitRoot !== null) visible = visible.filter(f => f.project === unitRoot || f.scope === 'repo');
  if (opts.changed) visible = visible.filter(f => opts.changed!.has(f.location.file));
  const onlyIds = new Set((opts.only ?? []).filter(x => x.startsWith('f_')));
  if (onlyIds.size) visible = visible.filter(f => onlyIds.has(f.id));
  const active = visible.filter(f => !f.suppressed);
  const summary = summarise(visible);
  const verdict = verdictOf(active, failOn);
  const linked = new Set(active.flatMap(f => f.surface ?? []));
  const entries: SurfaceEntry[] = routes.map(toSurfaceEntry);
  const report: Report = {
    schema: PRODUCT.schemaId,
    tool: { name: PRODUCT.name, version: PRODUCT.version },
    verdict,
    summary,
    projects: projectInfos(ctx, findings, failOn, unitRoot),
    surface: {
      entries: entries.length,
      public: entries.filter(e => e.exposure === 'public').length,
      unknown: entries.filter(e => e.exposure === 'unknown').length,
      public_with_writes: entries.filter(e => e.exposure === 'public' && e.effects.some(x => WRITE_EFFECTS.includes(x)))
        .length,
      list: (opts.surfaceFull ? entries : entries.filter(e => linked.has(e.id))).map(redactEntry),
    },
    findings: visible.map(redactFinding),
    next_steps: nextSteps(active, failOn, opts.deps ?? null),
    dependencies: opts.deps ? opts.deps.report : undefined,
    errors: ctx.errors.length
      ? ctx.errors.slice(0, 50).map(e => ({ file: e.file, message: redact(e.message) }))
      : undefined,
    stats: { files: ctx.files.length, parsed: ctx.parsedCount, ms: Date.now() - t0, cache: cacheState },
  };
  if (!report.dependencies) delete report.dependencies;
  return { report, ctx, routes, all: findings };
}

function normRoot(p: string): string {
  const r = p
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/\/+$/, '');
  return r === '' ? '.' : r;
}

function summarise(list: Finding[]): Summary {
  const active = list.filter(f => !f.suppressed);
  const summary: Summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    needs_review: 0,
    blocking_review: 0,
    suppressed: list.length - active.length,
  };
  for (const f of active) {
    summary[f.severity]++;
    if (f.status === 'needs_review') {
      summary.needs_review++;
      if (f.blocking) summary.blocking_review++;
    }
  }
  return summary;
}

/** Rules whose findings are a problem whatever is deployed: secrets in files, tracked key and env files. */
export const REPO_SCOPE_RULES = new Set(['SEC001', 'SEC004']);
const MANIFEST = /(^|\/)(package\.json|pyproject\.toml|Pipfile|requirements[^/]*\.txt|setup\.py)$/;

/** Scope of every finding, and the deploy unit of dependency findings: the nearest folder upwards holding a manifest. */
function assignUnits(ctx: ScanContext, findings: Finding[]): void {
  const manifestDirs = new Set(ctx.files.filter(f => MANIFEST.test(f)).map(dirOf));
  for (const f of findings) {
    f.scope = REPO_SCOPE_RULES.has(f.rule) ? 'repo' : 'project';
    if (!/^DEP\d+$/.test(f.rule)) continue;
    let d = dirOf(f.location.file);
    for (let i = 0; i < 40; i++) {
      if (manifestDirs.has(d)) {
        f.project = d;
        break;
      }
      if (d === '.') break;
      d = dirOf(d);
    }
  }
}

function projectInfos(
  ctx: ScanContext,
  findings: Finding[],
  failOn: Severity,
  only: string | null,
): Report['projects'] {
  const infos: Report['projects'] = ctx.projects.map(p => {
    const info: Report['projects'][number] = {
      root: p.root,
      name: p.name,
      packs: PACKS.filter(pk => pk.detect(p)).map(pk => pk.id),
      config: p.userConfig?.file ?? p.wrangler?.file ?? null,
    };
    if (p.userConfig && p.wrangler && p.userConfig.file !== p.wrangler.file) info.deployed_config = p.wrangler.file;
    return info;
  });
  // deploy units that hold only a manifest (a mobile app folder in a Worker repository) appear when they have findings
  for (const root of [...new Set(findings.map(f => f.project))].sort()) {
    if (infos.some(i => i.root === root)) continue;
    infos.push({
      root,
      name: root === '.' ? ctx.source.label.split(/[\\/]/).pop() || '.' : root.split('/').pop()!,
      packs: ['deps'],
      config: null,
    });
  }
  for (const info of infos) {
    const mine = findings.filter(f => f.project === info.root || f.scope === 'repo');
    info.summary = summarise(mine);
    info.verdict = verdictOf(
      mine.filter(f => !f.suppressed),
      failOn,
    );
  }
  return only === null ? infos : infos.filter(i => i.root === only);
}

function runRules(ctx: ScanContext, rules: Rule[], routes: RouteInfo[], deps: DepData | null): RawFinding[] {
  const raws: RawFinding[] = [];
  for (const project of ctx.projects) {
    const packs = PACKS.filter(p => p.detect(project));
    const projectRoutes = routes.filter(r => r.project === project.root);
    const prior: RawFinding[] = [];
    for (const rule of rules) {
      if (!packs.some(p => p.id === rule.pack)) continue;
      try {
        const out = rule.run(ctx, project, { routes: projectRoutes, priorFindings: prior, deps });
        for (const f of out) {
          f.rule = rule.id;
          f.project = project.root;
          raws.push(f);
          prior.push(f);
        }
      } catch (e: any) {
        ctx.errors.push({
          file: project.root,
          message: `rule ${rule.id} failed: ${String(e?.message || e).slice(0, 160)}`,
        });
      }
    }
  }
  return raws;
}

/** NO-GO when a confirmed finding or a blocking review is at or above the threshold; REVIEW for other reviews. */
export function verdictOf(active: Finding[], failOn: Severity): Verdict {
  if (active.some(f => (f.status === 'confirmed' || f.blocking) && severityAtLeast(f.severity, failOn))) return 'NO-GO';
  if (active.some(f => f.status === 'needs_review')) return 'REVIEW';
  return 'GO';
}

/** The code a finding points at, for the dismissal anchor: route handlers and their helpers, or the cited lines. */
function codeTextOf(ctx: ScanContext, r: RawFinding): string {
  if (r.codeText !== undefined) return r.codeText;
  if (r.surface?.length) {
    const rs = ctx.routes.filter(x => x.project === r.project && r.surface!.includes(routeId(x)));
    if (rs.length) return rs.map(x => routeText(ctx, x, 40000)).join('\n');
  }
  const lines = ctx.lines(r.file);
  return lines.slice(Math.max(0, r.line - 1), Math.max(r.line, r.endLine ?? r.line)).join('\n');
}

function redactRoute(r: RouteInfo): RouteInfo {
  return { ...r, guard: { ...r.guard, evidence: r.guard.evidence.map(x => ({ ...x, note: redact(x.note) })) } };
}

function redactEntry(e: SurfaceEntry): SurfaceEntry {
  return { ...e, guard: { ...e.guard, evidence: e.guard.evidence.map(x => ({ ...x, note: redact(x.note) })) } };
}

function redactFinding(f: Finding): Finding {
  return {
    ...f,
    evidence: redact(f.evidence),
    title: redact(f.title),
    why: redact(f.why),
    verify: redact(f.verify),
    review: f.review
      ? {
          question: redact(f.review.question),
          confirm_if: redact(f.review.confirm_if),
          dismiss_if: redact(f.review.dismiss_if),
        }
      : undefined,
  };
}

function group(ctx: ScanContext, raws: RawFinding[], rules: Rule[]): Finding[] {
  const byRule = new Map(rules.map(r => [r.id, r]));
  const groups = new Map<string, { raws: RawFinding[]; inline: string[] }>();
  for (const r of raws) {
    const reason = inlineIgnore(ctx, r);
    const key = [r.rule, r.project, r.file, r.group ?? '', r.status].join('\u0001');
    let g = groups.get(key);
    if (!g) {
      g = { raws: [], inline: [] };
      groups.set(key, g);
    }
    if (reason) g.inline.push(reason);
    else g.raws.push(r);
  }
  const out: Finding[] = [];
  const usedIds = new Set<string>();
  for (const [key, g] of groups) {
    const all = g.raws.length ? g.raws : [];
    const suppressedOnly = !all.length;
    const list = suppressedOnly
      ? raws.filter(r => [r.rule, r.project, r.file, r.group ?? '', r.status].join('\u0001') === key)
      : all;
    list.sort((a, b) => a.line - b.line);
    const first = list[0];
    const rule = byRule.get(first.rule)!;
    const anchors = list.map(r => normaliseAnchor(r.anchor ?? r.evidence)).sort();
    let id = 'f_' + stableHash([first.rule, first.file, first.group ?? anchors[0], first.status].join('|'));
    let n = 1;
    while (usedIds.has(id))
      id = 'f_' + stableHash([first.rule, first.file, first.group ?? anchors[0], first.status, String(n++)].join('|'));
    usedIds.add(id);
    const sev = list.reduce<Severity>(
      (s, r) => (r.severity && SEV_RANK[r.severity] > SEV_RANK[s] ? r.severity : s),
      first.severity ?? rule.severity,
    );
    const worst = list.find(r => (r.severity ?? rule.severity) === sev) ?? first;
    const lines: Array<[number, number]> = list.slice(0, 20).map(r => [r.line, r.endLine ?? r.line]);
    const f: Finding = {
      id,
      rule: first.rule,
      title: worst.title ?? rule.title,
      severity: sev,
      status: first.status,
      project: first.project,
      location: { file: first.file, startLine: worst.line, endLine: worst.endLine ?? worst.line },
      occurrences: list.length,
      evidence: worst.evidence.slice(0, 300),
      why: worst.why ?? rule.docs.why,
      fix: { summary: rule.docs.fix, steps: rule.docs.steps ?? [] },
      verify: worst.verify ?? rule.docs.verify,
      docs: `${PRODUCT.docsBase}${rule.id}`,
    };
    if (list.length > 1) f.lines = lines;
    if (first.status === 'needs_review')
      f.review = worst.review ??
        rule.review ?? {
          question: 'Read the cited code: is this reachable by callers who should not have it?',
          confirm_if: 'it is reachable',
          dismiss_if: 'it is not',
        };
    if (first.status === 'needs_review' && list.some(r => r.blocking)) f.blocking = true;
    const surf = [...new Set(list.flatMap(r => r.surface ?? []))];
    if (surf.length) f.surface = surf.slice(0, 20);
    f.code_hash = stableHash(
      list
        .map(r => codeTextOf(ctx, r).replace(/\s+/g, ' ').trim())
        .sort()
        .join('\u0002'),
      10,
    );
    if (suppressedOnly) f.suppressed = { reason: g.inline[0], source: 'inline' };
    out.push(f);
  }
  out.sort(
    (a, b) =>
      SEV_RANK[b.severity] - SEV_RANK[a.severity] ||
      (a.status === b.status ? 0 : a.status === 'confirmed' ? -1 : 1) ||
      Number(!!b.blocking) - Number(!!a.blocking) ||
      a.rule.localeCompare(b.rule) ||
      a.location.file.localeCompare(b.location.file) ||
      a.location.startLine - b.location.startLine,
  );
  return out;
}

function nextSteps(active: Finding[], failOn: Severity, deps: DepData | null): string[] {
  const steps: string[] = [];
  const blocking = active.filter(f => f.status === 'confirmed' && severityAtLeast(f.severity, failOn));
  const mustAnswer = active.filter(
    f => f.status === 'needs_review' && f.blocking && severityAtLeast(f.severity, failOn),
  );
  const review = active.filter(f => f.status === 'needs_review' && !mustAnswer.includes(f));
  const ids = (l: Finding[]) =>
    l
      .slice(0, 8)
      .map(f => f.id)
      .join(', ') + (l.length > 8 ? ` and ${l.length - 8} more` : '');
  if (blocking.length)
    steps.push(
      `Fix the ${plural(blocking.length, 'confirmed finding')} at ${failOn} or above: ${ids(blocking)}. Each has a fix and a verify command.`,
    );
  if (mustAnswer.length)
    steps.push(
      `Answer the ${plural(mustAnswer.length, 'blocking review')} before deploying: ${ids(mustAnswer)}. Read the cited code, then fix it, or dismiss it once with the reason that makes it safe (for example "protected by a Cloudflare Access policy on /api/admin/*"): \`${PRODUCT.cliName} resolve <id> --dismiss "<reason>"\`. The dismissal holds until that code changes.`,
    );
  if (review.length)
    steps.push(
      `Answer the review question of ${plural(review.length, 'needs_review finding')} by reading the cited code, highest severity first: ${ids(review)}. Fix it, or record the decision with \`${PRODUCT.cliName} resolve <id> --dismiss "<reason>"\`.`,
    );
  const minor = active.filter(f => f.status === 'confirmed' && !severityAtLeast(f.severity, failOn));
  if (minor.length)
    steps.push(`Then fix the ${plural(minor.length, 'lower-severity confirmed finding')}: ${ids(minor)}.`);
  if (deps && deps.report.status === 'incomplete')
    steps.push(
      `The dependency check is incomplete (${deps.report.note ?? 'registry lookups failed'}); run \`${PRODUCT.cliName} scan\` again when the network is available.`,
    );
  if (steps.length) steps.push(`Run \`${PRODUCT.cliName} scan\` again and confirm the verdict.`);
  return steps;
}

export { exposureOf, routeId, SEVERITIES };
