import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP011: Rule = {
  id: 'DEP011',
  title: 'Package named after a well-known tool from another project',
  severity: 'high',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: "The name belongs to a well-known tool (for example semgrep, trivy or Supabase's splinter), but the package on this registry is published by someone else. Agents install it expecting the tool and get unrelated or hostile code.",
    fix: 'Install the real tool the way its project documents it (the finding says where it lives), and remove this dependency.',
    verify: 'security-preflight packages npm:<name>   # expect ok after removal',
    bad: '"devDependencies": { "<the name of a well-known tool>": "^1.0.0" }   // the tool ships as a binary; the npm package of that name is someone else\'s',
    good: 'install Trivy from aquasecurity/trivy releases or its package manager',
    refs: ['https://github.com/aquasecurity/trivy', 'https://github.com/supabase/splinter'],
  },
  review: {
    question: 'Did you mean the well-known tool, or is this unrelated package the one you want?',
    confirm_if: 'you meant the tool named in the finding',
    dismiss_if: 'you chose this package on purpose for what it does',
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP011');
  },
};
