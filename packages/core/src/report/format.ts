// Output formats: text (short, for agents and terminals), markdown, SARIF, and the access map.
import { PRODUCT } from '../product';
import { plural } from '../util/plural';
import type { Finding, Report, SurfaceEntry } from '../schema/types';
import { ALL_RULES } from '../packs/index';
import { redact } from '../util/secrets';

const MAX_TEXT_FINDINGS = 30;

function loc(f: Finding): string {
  return `${f.project === '.' ? '' : f.project + '/'}${f.location.file.startsWith(f.project + '/') ? f.location.file.slice(f.project.length + 1) : f.location.file}:${f.location.startLine}`.replace(
    /^\.\//,
    '',
  );
}
function fileLoc(f: Finding): string {
  return `${f.location.file}:${f.location.startLine}`;
}

export function formatText(r: Report): string {
  const out: string[] = [];
  const ms = r.stats ? ` · ${(r.stats.ms / 1000).toFixed(1)} s` : '';
  out.push(
    `${PRODUCT.displayName} ${r.tool.version} · ${r.verdict} · ${plural(r.projects.length, 'project')} · ${r.stats?.files ?? '?'} files${ms}`,
  );
  const s = r.summary;
  out.push(
    `critical ${s.critical} · high ${s.high} · medium ${s.medium} · low ${s.low} · info ${s.info} · needs review ${s.needs_review} (blocking ${s.blocking_review}) · suppressed ${s.suppressed}`,
  );
  out.push(
    `Surface: ${r.surface.entries} routes · ${r.surface.public} public · ${r.surface.unknown} unclear · ${r.surface.public_with_writes} public with writes`,
  );
  if (r.dependencies) out.push(depLine(r));
  const active = r.findings.filter(f => !f.suppressed);
  const row = (f: Finding) => {
    const occ = f.occurrences > 1 ? ` (x${f.occurrences})` : '';
    return `${f.id}  ${f.severity.padEnd(8)} ${(f.status === 'confirmed' ? 'confirmed' : f.blocking ? 'BLOCKING' : 'review').padEnd(9)} ${f.rule.padEnd(7)} ${fileLoc(f)}  ${f.title}${occ}`.slice(
      0,
      220,
    );
  };
  if (r.projects.length > 1) {
    // group by project: each project's verdict counts its own findings plus repo-scope ones
    out.push('', 'Projects');
    // at most 8 lines: projects that are not GO first (the text output stays short)
    const order: Record<string, number> = { 'NO-GO': 0, REVIEW: 1, GO: 2 };
    const listed = r.projects.slice().sort((a, b) => (order[a.verdict ?? 'GO'] ?? 2) - (order[b.verdict ?? 'GO'] ?? 2));
    for (const p of listed.slice(0, 8)) {
      const s2 = p.summary;
      out.push(
        `- ${p.root} (${p.name}): ${p.verdict ?? '?'}${s2 ? ` · critical ${s2.critical} · high ${s2.high} · review ${s2.needs_review}` : ''}`,
      );
    }
    if (listed.length > 8)
      out.push(
        `- … and ${listed.length - 8} more (${listed.slice(8).every(p => p.verdict === 'GO') ? 'all GO' : 'see --json'})`,
      );
    let shown = 0;
    const groups: Array<[string, Finding[]]> = r.projects.map(p => [
      p.root,
      active.filter(f => f.scope !== 'repo' && f.project === p.root),
    ]);
    groups.push(['Whole repository (counts in every project)', active.filter(f => f.scope === 'repo')]);
    for (const [title, list] of groups) {
      if (!list.length || shown >= MAX_TEXT_FINDINGS) continue;
      out.push('', title);
      for (const f of list) {
        if (shown++ >= MAX_TEXT_FINDINGS) break;
        out.push(row(f));
      }
    }
  } else {
    if (active.length) out.push('');
    for (const f of active.slice(0, MAX_TEXT_FINDINGS)) out.push(row(f));
  }
  if (active.some(f => f.blocking))
    out.push(
      'BLOCKING = a review that must be answered once (fixed, or dismissed with a reason) before the verdict can be GO.',
    );
  if (active.length > MAX_TEXT_FINDINGS)
    out.push(`… and ${active.length - MAX_TEXT_FINDINGS} more (use --json or --format md for all)`);
  if (r.next_steps.length) {
    out.push('', 'Next steps');
    r.next_steps.forEach((n, i) => out.push(`${i + 1}. ${n}`));
  }
  if (r.errors?.length)
    out.push('', `${plural(r.errors.length, 'file')} could not be fully analysed (see --json errors).`);
  out.push(`Details: ${PRODUCT.cliName} scan --only <id> --json · ${PRODUCT.cliName} explain <RULE>`);
  return redact(out.join('\n'));
}

function depLine(r: Report): string {
  const d = r.dependencies!;
  if (d.status === 'skipped') return `Dependencies: not checked (${d.note ?? 'skipped'})`;
  return `Dependencies: ${plural(d.packages, 'package')}, ${d.direct} direct · block ${d.block} · caution ${d.caution}${d.status === 'incomplete' ? ` · INCOMPLETE (${d.note ?? 'lookups failed'})` : ''}`;
}

export function formatMarkdown(r: Report): string {
  const out: string[] = [];
  out.push(`# ${PRODUCT.displayName} report: ${r.verdict}`, '');
  const s = r.summary;
  out.push(
    `| critical | high | medium | low | info | needs review | blocking reviews | suppressed |`,
    `|---|---|---|---|---|---|---|---|`,
    `| ${s.critical} | ${s.high} | ${s.medium} | ${s.low} | ${s.info} | ${s.needs_review} | ${s.blocking_review} | ${s.suppressed} |`,
    '',
  );
  if (r.dependencies) out.push(depLine(r), '');
  out.push(
    `Projects: ${r.projects.map(p => `\`${p.root}\` (${p.packs.join(', ')})${p.verdict ? ' ' + p.verdict : ''}`).join(', ')}`,
    '',
  );
  out.push(
    `Surface: ${r.surface.entries} routes, ${r.surface.public} public, ${r.surface.unknown} unclear, ${r.surface.public_with_writes} public with writes.`,
    '',
  );
  for (const f of r.findings) {
    out.push(
      `## ${f.id} · ${f.severity} · ${f.status}${f.blocking ? ' · **blocking**' : ''}${f.suppressed ? ` · suppressed${f.suppressed.by ? ` by ${f.suppressed.by}${f.suppressed.at ? ' ' + f.suppressed.at : ''}` : ''}` : ''} · ${f.rule} · ${f.scope === 'repo' ? 'whole repository' : `project ${f.project}`}`,
      '',
      `**${f.title}**`,
      '',
      `\`${loc(f)}\`${f.occurrences > 1 ? ` (${f.occurrences} occurrences)` : ''}`,
      '',
      '```',
      f.evidence,
      '```',
      '',
      f.why,
      '',
      `Fix: ${f.fix.summary}`,
    );
    if (f.fix.steps.length) f.fix.steps.forEach((st, i) => out.push(`${i + 1}. ${st}`));
    out.push('', `Verify: \`${f.verify}\``);
    if (f.review)
      out.push(
        '',
        `Review${f.blocking ? ' (blocking: answer before deploying)' : ''}: ${f.review.question} Confirm if ${f.review.confirm_if}. Dismiss if ${f.review.dismiss_if}.`,
      );
    if (f.dismissal_outdated)
      out.push('', `An earlier dismissal ("${f.dismissal_outdated.reason}") no longer applies: the code changed.`);
    out.push('');
  }
  if (r.next_steps.length) {
    out.push('## Next steps', '');
    r.next_steps.forEach((n, i) => out.push(`${i + 1}. ${n}`));
  }
  return redact(out.join('\n'));
}

export function formatSarif(r: Report): string {
  const used = new Set(r.findings.map(f => f.rule));
  const rules = ALL_RULES.filter(x => used.has(x.id)).map(x => ({
    id: x.id,
    name: x.title.replace(/[^A-Za-z0-9]+/g, ''),
    shortDescription: { text: x.title },
    fullDescription: { text: x.docs.why },
    help: { text: `${x.docs.fix}\nVerify: ${x.docs.verify}` },
    defaultConfiguration: { level: level(x.severity) },
    properties: { category: x.category, severity: x.severity, tags: ['security', x.pack] },
  }));
  const results = r.findings
    .filter(f => !f.suppressed)
    .map(f => ({
      ruleId: f.rule,
      level: level(f.severity),
      message: {
        text: `${f.title}${f.status === 'needs_review' && f.review ? ` ${f.blocking ? 'Blocking review' : 'Review'}: ${f.review.question}` : ''}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.location.file },
            region: { startLine: f.location.startLine, endLine: f.location.endLine },
          },
        },
      ],
      partialFingerprints: { securityPreflightFindingId: f.id },
      properties: {
        status: f.status,
        severity: f.severity,
        occurrences: f.occurrences,
        blocking: !!f.blocking,
        project: f.project,
        scope: f.scope ?? 'project',
      },
    }));
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: { name: PRODUCT.displayName, version: r.tool.version, informationUri: PRODUCT.schemaUrl, rules },
        },
        results,
      },
    ],
  };
  return redact(JSON.stringify(sarif, null, 2));
}

function level(s: string): 'error' | 'warning' | 'note' {
  return s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note';
}

export function formatMap(entries: SurfaceEntry[], opts: { max?: number } = {}): string {
  const max = opts.max ?? 400;
  const groups: Array<[string, (e: SurfaceEntry) => boolean]> = [
    ['Anyone on the internet', e => e.exposure === 'public'],
    ['Could not tell', e => e.exposure === 'unknown'],
    ['Needs a login', e => e.exposure === 'authenticated'],
    ['Admin only', e => e.exposure === 'admin'],
  ];
  const out: string[] = ['Who can do what (observed from the code, not yet approved)'];
  let n = 0;
  for (const [title, pick] of groups) {
    const list = entries.filter(pick).sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
    if (!list.length) continue;
    out.push('', `${title} (${list.length})`);
    for (const e of list) {
      if (n++ >= max) break;
      let what = e.description ?? '';
      if (e.exposure === 'unknown') what = `guard unclear${e.guard.evidence[0] ? ': ' + e.guard.evidence[0].note : ''}`;
      if (e.exposure === 'public' && e.guard.identity_source === 'client_header')
        what += ' (identity from a header the caller sets)';
      const left = `- ${e.method} ${e.path}: ${what}`;
      out.push(`${left.length > 90 ? left.slice(0, 89) + '…' : left.padEnd(90)} ${e.location.file}:${e.location.line}`);
    }
  }
  if (n > max) out.push('', `… ${n - max} more (use --json)`);
  if (!entries.length)
    out.push('', 'No routes found. If this app has an API, the extractor did not recognise its routing style.');
  return redact(out.join('\n'));
}
