import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP009: Rule = {
  id: 'DEP009',
  title: 'Dependency confusion: internal name unclaimed on the public registry',
  severity: 'high',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'A private registry or extra index is configured and the public registry is consulted too, but this name does not exist publicly. Whoever registers it there first, usually with a higher version number, can be installed instead of the internal package.',
    fix: 'Serve internal names only from the private registry: an npm scope mapped to it in .npmrc (@company:registry=…), uv explicit indexes or pip --index-url instead of --extra-index-url. Optionally register a placeholder under the name on the public registry.',
    verify:
      'security-preflight packages pypi:<name>   # then confirm the package manager resolves it only from the private index',
    bad: '--extra-index-url https://pypi.company.internal/simple\n<internal-package>==1.2.0   # the internal name, unclaimed on public PyPI',
    good: '--index-url https://pypi.company.internal/simple   # the internal index proxies PyPI',
    refs: ['https://docs.astral.sh/uv/concepts/indexes/', 'https://docs.npmjs.com/cli/v11/using-npm/scope'],
  },
  review: {
    question:
      'Is this an internal package served by the private registry, and does the package manager also ask the public registry for it?',
    confirm_if: 'the public registry is consulted for this name (extra index, a proxy that merges public packages)',
    dismiss_if:
      'the name is pinned to the private registry only (scope mapping, explicit index), or the public name is registered by your organisation',
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP009');
  },
};
