import type { Rule } from '../types';
import { dep007 } from './DEP007-run';

export const DEP007: Rule = {
  id: 'DEP007',
  title: 'Unpinned or unverifiable dependencies',
  severity: 'low',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'Without a committed lockfile every install can resolve different versions, including a freshly hijacked one. Ranges like * or latest accept any release; git and URL dependencies skip registry checks and can change under the same reference.',
    fix: 'Commit the lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, uv.lock, poetry.lock), use ranges with a major version, and depend on published versions instead of git or URL sources.',
    verify: 'git ls-files | grep -E "lock"   # the lockfile is listed',
    bad: '"dependencies": { "left-pad": "*", "utils": "github:someone/utils" }   // and no lockfile',
    good: '"dependencies": { "left-pad": "^1.3.0" }   // package-lock.json committed',
    refs: ['https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json'],
  },
  run(ctx, p, env) {
    return dep007(ctx, p, env.deps);
  },
};
