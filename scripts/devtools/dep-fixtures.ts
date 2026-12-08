// The DEP findings and the dependency report of every DEP fixture.
//   node scripts/dev.mjs scripts/devtools/dep-fixtures.ts
import * as path from 'node:path';
import { scanFixtureWithDeps } from '../../tests/support/fixtures';
const FIXTURES = path.resolve('fixtures');
for (const id of [
  'DEP001',
  'DEP002',
  'DEP003',
  'DEP004',
  'DEP005',
  'DEP006',
  'DEP007',
  'DEP008',
  'DEP009',
  'DEP010',
  'DEP011',
]) {
  for (const side of ['bad', 'good']) {
    const r = await scanFixtureWithDeps(path.join(FIXTURES, 'rules', id, side));
    const f = r.all.filter(x => x.rule.startsWith('DEP'));
    console.log(
      `${id} ${side}: ${r.report.dependencies?.status} block=${r.report.dependencies?.block} caution=${r.report.dependencies?.caution} ${r.report.dependencies?.note ?? ''}`,
    );
    for (const x of f) console.log(`   ${x.rule} ${x.severity} ${x.status} ${x.title} | ${x.why.slice(0, 140)}`);
  }
}
