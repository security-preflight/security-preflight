import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP002: Rule = {
  id: 'DEP002',
  title: 'Known malicious package',
  severity: 'critical',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'An advisory (OSV MAL- entry or a GitHub malware advisory) says this package steals data or runs harmful code. Installing it once is enough: treat the machine as compromised.',
    fix: 'Remove the package and anything that depends on it, reinstall from a clean lockfile, and rotate every key that was on a machine where it was installed.',
    steps: [
      'Remove the dependency (or the package that pulls it in) and regenerate the lockfile.',
      'Delete node_modules / the virtualenv and reinstall.',
      'Rotate tokens, keys and passwords present on machines and CI runners that installed it.',
    ],
    verify: 'security-preflight packages npm:<name>   # expect block to disappear after removal; scan again',
    bad: '"dependencies": { "crossenv": "^1.0.0" }   // malware, the real package is cross-env',
    good: '"dependencies": { "cross-env": "^7.0.3" }',
    refs: ['https://osv.dev/', 'https://github.com/ossf/malicious-packages'],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP002');
  },
};
