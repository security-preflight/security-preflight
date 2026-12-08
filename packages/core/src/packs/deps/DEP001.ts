import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP001: Rule = {
  id: 'DEP001',
  title: 'Dependency does not exist on the public registry',
  severity: 'critical',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'The manifest names a package that nobody has published. Anyone can register that name, and the next install runs their code with your rights. AI models hallucinate plausible package names; attackers register them so that an install runs their code (slopsquatting).',
    fix: 'Replace it with the real package (the finding names the closest one), or remove it. If it is an internal package, configure the private registry for it (.npmrc scope, --index-url) so the public registry is never asked.',
    verify: 'security-preflight packages npm:<name>   # expect ok',
    bad: '"dependencies": { "security-preflight-test-missing": "^1.0.0" }   // a hallucinated package name: no such package (shown with the tool\'s built-in test name)',
    good: '"dependencies": { "react-dom": "^19.1.0" }',
    refs: [
      'https://docs.npmjs.com/cli/v11/configuring-npm/npmrc',
      'https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-i',
    ],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP001');
  },
};
