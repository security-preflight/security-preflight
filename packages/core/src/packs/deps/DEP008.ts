import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP008: Rule = {
  id: 'DEP008',
  title: 'Deprecated or withdrawn package version',
  severity: 'low',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'The maintainers deprecated this version (npm) or yanked it (PyPI). It no longer gets fixes, and the deprecation message often names a security reason or a replacement.',
    fix: 'Follow the deprecation message: move to the replacement or a supported version.',
    verify: 'security-preflight packages npm:<name>@<version>   # expect ok',
    bad: '"request": "^2.88.2"   // deprecated',
    good: 'use fetch (built in) or undici',
    refs: ['https://docs.npmjs.com/cli/v11/commands/npm-deprecate', 'https://peps.python.org/pep-0592/'],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP008');
  },
};
