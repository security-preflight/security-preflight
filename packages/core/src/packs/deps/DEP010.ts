import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP010: Rule = {
  id: 'DEP010',
  title: 'Scoped package that does not exist',
  severity: 'critical',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: "The scoped name is not published. If the scope itself is unclaimed, anyone can create it and publish this exact name. AI models hallucinate names under real vendors' scopes (for example @semgrep/mcp or @snyk/mcp).",
    fix: "Use the vendor's real package (check its documentation), or remove the dependency. For an internal scope, map it to your private registry in .npmrc.",
    verify: 'security-preflight packages npm:@<scope>/<name>   # expect ok',
    bad: '"dependencies": { "@semgrep/mcp": "^1.0.0" }   // a hallucinated name under a real vendor\'s scope',
    good: "use the vendor's documented package or CLI",
    refs: ['https://docs.npmjs.com/cli/v11/using-npm/scope'],
  },
  review: {
    question: 'Is this a private package of an organisation that owns the scope (installed with an npm token)?',
    confirm_if: 'nobody in your team publishes it',
    dismiss_if: 'your organisation owns the scope and publishes this as a private package',
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP010');
  },
};
