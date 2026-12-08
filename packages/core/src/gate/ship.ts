// Ship and push gate judgement: compare the gate-blocking findings of the project being shipped with the
// known findings, block only new ones, and keep the safety net on weakening. Pure: the CLI runs the scan and stores state.

import { PRODUCT } from '../product';
import { plural } from '../util/plural';
import type { Finding, Severity } from '../schema/types';
import { severityAtLeast } from '../engine';
import { clean, makeDecision, pass, q } from './messages';
import type { GateDecision } from './types';
import { refOf, type FindingRef, type ProjectState } from './state';

export interface ShipInput {
  state: ProjectState;
  /** Every finding of the scan of the whole root (suppressed ones included). */
  findings: Finding[];
  /** Which findings belong to what is being shipped (its project plus repo scope); all when absent (a push). */
  inScope?: (f: { project: string; scope?: string; rule?: string }) => boolean;
  failOn: Severity;
  /** Rule ids enabled in this scan. */
  rules: string[];
  /** Dependency lookups ran and completed in this run; when false the previous dependency check stands. */
  depsFresh: boolean;
  /** Dependency findings of this run (when depsFresh) or of the last complete check. */
  baseline: Set<string>;
  /** What is being shipped, for messages: `wrangler deploy`, `git push origin main`. */
  what: string;
  gate: 'ship' | 'push';
  digests: { config: string; baseline: string; inline: number; configIgnores: string[] };
  /** The scan finished (not cut by a deadline). Known findings change only after a complete scan. */
  complete: boolean;
  now: Date;
  /** The first check run by `init`: the one-time notice speaks of deploys and pushes. */
  fromInit?: boolean;
}

export function isGateBlocking(f: Finding, failOn: Severity): boolean {
  if (f.suppressed) return false;
  if (!severityAtLeast(f.severity, failOn)) return false;
  return f.status === 'confirmed' || !!f.blocking;
}

const isDep = (rule: string) => /^DEP\d+$/.test(rule);

function row(f: FindingRef): string {
  return `${f.id}  ${f.severity.padEnd(8)} ${f.rule.padEnd(7)} ${clean(f.file, 80)}:${f.line}  ${clean(f.title, 90)}${f.status === 'needs_review' ? ' (blocking review)' : ''}`;
}

function counts(list: FindingRef[]): string {
  const c = list.filter(f => f.severity === 'critical').length,
    h = list.filter(f => f.severity === 'high').length;
  return `critical ${c}, high ${h}${list.length - c - h ? `, other ${list.length - c - h}` : ''}`;
}

export function judgeShip(inp: ShipInput): { decision: GateDecision; state: ProjectState } {
  const st: ProjectState = structuredClone(inp.state);
  const nowIso = inp.now.toISOString();
  const code = inp.findings.filter(f => !isDep(f.rule));
  const deps = inp.findings.filter(f => isDep(f.rule));
  const blockingCode = code.filter(f => isGateBlocking(f, inp.failOn)).map(refOf);
  const blockingDeps = inp.depsFresh
    ? deps.filter(f => isGateBlocking(f, inp.failOn)).map(refOf)
    : (st.depCheck?.blocking ?? []);
  const blocking = [...blockingCode, ...blockingDeps];
  const sorted = (l: FindingRef[]) =>
    l
      .slice()
      .sort((a, b) =>
        a.severity === b.severity ? 0 : a.severity === 'critical' ? -1 : b.severity === 'critical' ? 1 : 0,
      );
  const label = clean(inp.what, 80);

  // first time: everything already there is known; say so once
  if (!st.known) {
    st.known = Object.fromEntries(blocking.map(f => [f.id, { rule: f.rule, severity: f.severity, at: nowIso }]));
    st.knownRules = inp.rules.filter(r => inp.depsFresh || !isDep(r)).sort();
    st.digests = { config: inp.digests.config, baseline: inp.digests.baseline, inline: inp.digests.inline, at: nowIso };
    remember(st, inp, blocking, blockingDeps, nowIso);
    const worst = sorted(blocking).slice(0, 3);
    const scope = inp.fromInit
      ? 'deploys, publishes and pushes to the default branch'
      : inp.gate === 'push'
        ? 'pushes to the default branch'
        : 'deploy and publish commands';
    const agent = blocking.length
      ? [
          `Security Preflight now checks ${scope} in this project. It found ${plural(blocking.length, 'existing finding')} that would block (${counts(blocking)}). They are recorded as the baseline: only new findings block, these do not. Worst:`,
          ...worst.map(row),
          `List them all: ${PRODUCT.cliName} scan --json`,
        ]
      : [
          `Security Preflight now checks ${scope} in this project. No blocking finding was found; from now on new findings block ${inp.fromInit ? 'them' : label}.`,
        ];
    const user = blocking.length
      ? `Security Preflight: ${plural(blocking.length, 'existing finding')} recorded as the baseline (${counts(blocking)}); only new findings block. List: ${PRODUCT.cliName} scan`
      : `Security Preflight: now checking ${label}; no blocking finding.`;
    return { decision: makeDecision(inp.gate, 'note', agent, user, { findings: blocking.map(f => f.id) }), state: st };
  }

  const known = st.known;
  const inScope = inp.inScope ?? (() => true);
  const fresh = blocking.filter(f => !known[f.id] && !inp.baseline.has(f.id));
  // A rule that had not run when the list was made (a tool update, or dependency rules whose first lookups did not
  // finish): its findings are known, across the whole root, with a one-time note.
  const rulesThen = new Set(st.knownRules ?? []);
  const fromNewRules = fresh.filter(f => !rulesThen.has(f.rule));
  const realNew = fresh.filter(f => rulesThen.has(f.rule) && inScope(f));
  const notes: string[] = [];
  for (const f of fromNewRules) known[f.id] = { rule: f.rule, severity: f.severity, at: nowIso };
  if (fromNewRules.length)
    notes.push(
      `Security Preflight: ${plural(fromNewRules.length, 'finding')} from ${fromNewRules.length === 1 ? 'a rule' : 'rules'} that had not run before (${[...new Set(fromNewRules.map(f => f.rule))].join(', ')}) are added to the baseline and do not block. List: ${PRODUCT.cliName} scan --only ${fromNewRules
        .slice(0, 5)
        .map(f => f.id)
        .join(',')}`,
    );

  // safety net: weakening that happened without an ask
  let askLines: string[] | null = null;
  const prev = st.digests;
  if (prev && inp.complete) {
    const changed: string[] = [];
    if (prev.config !== inp.digests.config)
      changed.push(
        `${PRODUCT.configFile} changed (${inp.digests.configIgnores.length} ignore entr${inp.digests.configIgnores.length === 1 ? 'y' : 'ies'} now${
          inp.digests.configIgnores.length
            ? ': ' +
              inp.digests.configIgnores
                .slice(0, 3)
                .map(x => q(x, 70))
                .join(', ')
            : ''
        })`,
      );
    if (prev.baseline !== inp.digests.baseline) changed.push(`${PRODUCT.baselineFile} changed`);
    if (prev.inline !== inp.digests.inline)
      changed.push(`inline ${PRODUCT.ignoreComment} suppressions: ${prev.inline} before, ${inp.digests.inline} now`);
    const asked = st.weakenAskAt && st.weakenAskAt > prev.at;
    if (changed.length && !asked) askLines = changed;
    st.digests = { config: inp.digests.config, baseline: inp.digests.baseline, inline: inp.digests.inline, at: nowIso };
  }

  // new non-blocking reviews: one short note each, once
  const seen = new Set(st.lastScan?.reviewsSeen ?? []);
  const reviews = code.filter(
    f =>
      inScope(f) &&
      !f.suppressed &&
      f.status === 'needs_review' &&
      !f.blocking &&
      severityAtLeast(f.severity, 'medium') &&
      !seen.has(f.id),
  );

  if (inp.complete) {
    // fixed findings leave the list (a fix that comes back counts as new); unfinished dependency checks keep theirs
    const current = new Set(blocking.map(f => f.id));
    for (const id of Object.keys(known)) {
      if (current.has(id)) continue;
      if (isDep(known[id].rule) && !inp.depsFresh) continue;
      delete known[id];
    }
    // new blocking findings still open after this check (not known, not in the baseline): the session gate names them
    const open = blocking.filter(f => !known[f.id] && !inp.baseline.has(f.id)).map(f => f.id);
    remember(
      st,
      inp,
      blocking,
      blockingDeps,
      nowIso,
      reviews.map(f => f.id),
      open,
    );
    // rules that ran now are "old" from here on (dependency rules only once their lookups ran)
    st.knownRules = [
      ...new Set([...(st.knownRules ?? []), ...inp.rules.filter(r => inp.depsFresh || !isDep(r))]),
    ].sort();
  }

  if (realNew.length) {
    const list = sorted(realNew);
    const shown = list.slice(0, 18);
    const agent = [
      `Security Preflight: NO-GO for ${label} (${plural(realNew.length, 'new blocking finding')} since the gate first saw this project)`,
      ...shown.map(row),
      ...(list.length > shown.length ? [`… and ${list.length - shown.length} more`] : []),
      `Details and fixes: ${PRODUCT.cliName} scan --only ${list
        .slice(0, 8)
        .map(f => f.id)
        .join(',')} --json`,
      `Fix them, then run the command again. A blocking review can be answered once: ${PRODUCT.cliName} resolve <id> --dismiss "<what makes it safe>" (it requires the developer's approval).`,
      ...notes,
    ];
    const user = `Security Preflight blocked ${label}: ${plural(realNew.length, 'new blocking finding')} (${counts(realNew)}).`;
    return { decision: makeDecision(inp.gate, 'deny', agent, user, { findings: list.map(f => f.id) }), state: st };
  }
  if (askLines) {
    st.weakenAskAt = nowIso;
    const agent = [
      `Security Preflight: what the gate reports was changed without the developer's approval:`,
      ...askLines.map(l => '- ' + l),
      `${label} requires the developer's approval first.`,
    ];
    const user = [
      `Security Preflight: findings were dismissed or suppressed since the last check (${plural(askLines.length, 'change')}). Allow ${label}?`,
      clean(askLines[0], 200),
    ];
    return { decision: makeDecision(inp.gate, 'ask', agent, user), state: st };
  }
  if (reviews.length || notes.length) {
    const top = reviews.slice(0, 4);
    const agent = [
      ...(top.length
        ? [
            `Security Preflight: ${plural(reviews.length, 'new review question')} (not blocking):`,
            ...top.map(f => row(refOf(f))),
            `Answer them: ${PRODUCT.cliName} scan --only ${top.map(f => f.id).join(',')} --json`,
          ]
        : []),
      ...notes,
    ].slice(0, 6);
    return {
      decision: makeDecision(
        inp.gate,
        'note',
        agent,
        top.length
          ? `Security Preflight: ${plural(reviews.length, 'new review question')} for ${label}; not blocking.`
          : '',
        { findings: top.map(f => f.id) },
      ),
      state: st,
    };
  }
  return { decision: pass(inp.gate), state: st };
}

function remember(
  st: ProjectState,
  inp: ShipInput,
  blocking: FindingRef[],
  blockingDeps: FindingRef[],
  nowIso: string,
  newReviews: string[] = [],
  open: string[] = [],
): void {
  const reviewsSeen = [...new Set([...(st.lastScan?.reviewsSeen ?? []), ...newReviews])].slice(-500);
  const openSet = new Set(open);
  const knownList = blocking.filter(f => !openSet.has(f.id));
  st.lastScan = {
    at: nowIso,
    blocking: blocking.slice(0, 200),
    reviewsSeen,
    highOrAbove: {
      critical: knownList.filter(f => f.severity === 'critical').length,
      high: knownList.filter(f => f.severity === 'high').length,
    },
    open: open.slice(0, 50),
  };
  if (inp.depsFresh)
    st.depCheck = {
      at: nowIso,
      digest: st.depCheck?.digest ?? '',
      blocking: blockingDeps.slice(0, 200),
      ids: blockingDeps.map(f => f.id),
    };
}
