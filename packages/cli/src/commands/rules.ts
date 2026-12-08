import { PRODUCT } from '../../../core/src/product';
import { ALL_RULES, ruleById } from '../../../core/src/packs/index';
import { RULE_REPORTS } from '../../../core/src/packs/reports';
import { type Args } from '../args';
import { outputFormat } from './scan';

export function runRules(a: Args): void {
  if (outputFormat(a) === 'json') {
    process.stdout.write(
      JSON.stringify(
        ALL_RULES.map(r => ({
          id: r.id,
          title: r.title,
          severity: r.severity,
          category: r.category,
          pack: r.pack,
          experimental: !!r.experimental,
          reports: RULE_REPORTS[r.id],
        })),
        null,
        2,
      ) + '\n',
    );
    return;
  }
  const lines = ALL_RULES.map(
    r =>
      `${r.id.padEnd(8)} ${r.severity.padEnd(8)} ${r.pack.padEnd(10)} ${r.title}${r.experimental ? '  [experimental, off by default]' : ''}`,
  );
  process.stdout.write(
    lines.join('\n') + `\n\n${ALL_RULES.length} rules. ${PRODUCT.cliName} explain <ID> for details.\n`,
  );
}

export function runExplain(a: Args): void {
  const id = a._[1];
  const r = id ? ruleById(id) : undefined;
  if (!r) {
    process.stderr.write(`unknown rule: ${id ?? '(none)'}. ${PRODUCT.cliName} rules lists them.\n`);
    process.exitCode = 2;
    return;
  }
  if (outputFormat(a) === 'json') {
    const { run, ...rest } = r;
    void run;
    process.stdout.write(JSON.stringify({ ...rest, reports: RULE_REPORTS[r.id] }, null, 2) + '\n');
    return;
  }
  process.stdout.write(ruleMarkdown(r.id) + '\n');
}

export function ruleMarkdown(id: string): string {
  const r = ruleById(id)!;
  const rep = RULE_REPORTS[r.id];
  const out = [
    `# ${r.id}: ${r.title}`,
    '',
    `Severity: ${r.severity} · Category: ${r.category} · Pack: ${r.pack} · Reports: ${rep === 'both' ? 'confirmed findings and review questions' : rep === 'review' ? 'review questions' : 'confirmed findings'}${r.experimental ? ' · Experimental (off by default)' : ''}`,
    '',
  ];
  if (r.experimental && r.note) out.push(`Why experimental: ${r.note}`, '');
  out.push('## Why it matters', '', r.docs.why, '', '## How to fix', '', r.docs.fix, '');
  if (r.docs.steps?.length) {
    r.docs.steps.forEach((s, i) => out.push(`${i + 1}. ${s}`));
    out.push('');
  }
  out.push(
    '## How to verify',
    '',
    '```',
    r.docs.verify,
    '```',
    '',
    '## Bad',
    '',
    '```',
    r.docs.bad,
    '```',
    '',
    '## Good',
    '',
    '```',
    r.docs.good,
    '```',
    '',
  );
  if (r.review)
    out.push(
      '## Review question',
      '',
      `${r.review.question}`,
      '',
      `- Confirm if: ${r.review.confirm_if}`,
      `- Dismiss if: ${r.review.dismiss_if}`,
      '',
    );
  if (r.docs.refs.length) {
    out.push('## References', '');
    r.docs.refs.forEach(x => out.push(`- ${x}`));
    out.push('');
  }
  out.push(`Check it: \`${PRODUCT.cliName} scan --only ${r.id}\``);
  return out.join('\n');
}
