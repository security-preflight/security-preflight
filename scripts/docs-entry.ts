// Writes docs/rules/<ID>.md and docs/rules/README.md from the rule definitions.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ALL_RULES } from '../packages/core/src/packs/index';
import { ruleMarkdown } from '../packages/cli/src/commands/rules';
import { PRODUCT } from '../packages/core/src/product';
const out = path.resolve('docs/rules');
fs.mkdirSync(out, { recursive: true });
for (const r of ALL_RULES) fs.writeFileSync(path.join(out, `${r.id}.md`), ruleMarkdown(r.id) + '\n');
const index = [
  `# ${PRODUCT.displayName} rules`,
  '',
  'Generated from the rule definitions by `npm run docs`. Do not edit by hand.',
  '',
  '| Id | Severity | Pack | Title |',
  '|---|---|---|---|',
  ...ALL_RULES.map(
    r => `| [${r.id}](${r.id}.md) | ${r.severity} | ${r.pack} | ${r.title}${r.experimental ? ' (experimental)' : ''} |`,
  ),
];
fs.writeFileSync(path.join(out, 'README.md'), index.join('\n') + '\n');
console.log(`wrote ${ALL_RULES.length} rule pages to docs/rules`);
