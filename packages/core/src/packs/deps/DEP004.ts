import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP004: Rule = {
  id: 'DEP004',
  title: 'Very new package or version',
  severity: 'medium',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'The package was first published less than 30 days ago, or the version less than 72 hours ago. Newly published versions are held back for 72 hours (a release cooldown) and new packages for 30 days, because most malicious releases are removed within days.',
    fix: 'Prefer an established package. For a newly published version of an established package, install the newest version older than 72 hours (the finding names it), or wait. Some package managers can enforce a minimum release age.',
    verify: 'security-preflight packages npm:<name>@<version>   # expect ok once it is older',
    bad: '"vite": "<the version published today>"   // inside the 72-hour release cooldown',
    good: '"vite": "<the newest version older than 72 hours>"',
    refs: ['https://docs.npmjs.com/cli/v11/commands/npm-view'],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP004');
  },
};
