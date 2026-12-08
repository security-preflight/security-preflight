// Classifier timing on hostile inputs of about 1 MB (long words, deep nesting, unbalanced quotes), best of three.
//   node scripts/dev.mjs scripts/devtools/classify-hostile.ts
import { classify } from '../../packages/core/src/gate/classify';
const cases: Record<string, string> = {
  long_word: 'npm i left-pad ' + 'x'.repeat(1_100_000),
  nested_subst: '$('.repeat(5000) + 'npm i left-pad' + ')'.repeat(5000),
  quotes: '"'.repeat(100_001),
  pipes: 'a | '.repeat(50_000) + 'sh',
  bash_c: "bash -c '".repeat(200) + 'npm i left-pad',
  heredocs: '<<EOF\n'.repeat(10_000),
  backticks: '`'.repeat(30_001),
  many_cmds: 'npm i left-pad; '.repeat(60_000),
  spaces: ' '.repeat(1_000_000) + 'npm i x',
};
for (const [k, v] of Object.entries(cases)) {
  let best = 1e9;
  for (let i = 0; i < 3; i++) {
    const t = performance.now();
    classify(v, { cwd: '/w', readFile: () => null });
    best = Math.min(best, performance.now() - t);
  }
  console.log(k.padEnd(14), (v.length / 1024).toFixed(0).padStart(5), 'KB', best.toFixed(1), 'ms');
}
