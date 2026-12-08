import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP003: Rule = {
  id: 'DEP003',
  title: 'Known vulnerability in the installed version',
  severity: 'high',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'The version in the lockfile has a published vulnerability scored 7.0 or higher (CVSS). Exploits for such advisories are often public.',
    fix: 'Update to the fixed version named in the finding (npm update <name>, or bump the pin and relock). For a transitive package, update the direct dependency that pulls it in.',
    verify: 'security-preflight packages npm:<name>@<fixed version>   # expect ok',
    bad: '"lodash": "4.17.15"   // GHSA-35jh-r3h4-6jhm, fixed in 4.17.21',
    good: '"lodash": "4.17.21"',
    refs: ['https://osv.dev/', 'https://www.first.org/cvss/v3.1/specification-document'],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP003');
  },
};
