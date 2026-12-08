import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP006: Rule = {
  id: 'DEP006',
  title: 'Install scripts in a new or little-used package',
  severity: 'medium',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: "The package runs code when it is installed (preinstall, install or postinstall), and it is under 90 days old or has under 1,000 downloads a week. That code runs before anyone reviews it, with your user's rights.",
    fix: 'Use a well-established alternative, or install with install scripts switched off after reading what the script does: npm, pnpm, Bun and Yarn 1 take --ignore-scripts, Yarn 2 and later --mode=skip-build. Bun runs dependency scripts only for packages listed in trustedDependencies. The gate does not ask about install scripts when the switch is on the command.',
    verify: 'security-preflight packages npm:<name>   # expect ok',
    bad: '"<a package first published last month>": "1.0.2"   // postinstall: node setup.js, 40 downloads a week',
    good: '"esbuild": "^0.25.0"   // an install script too, but years of history and millions of downloads a week',
    refs: [
      'https://docs.npmjs.com/cli/v11/using-npm/scripts#npm-install',
      'https://docs.npmjs.com/cli/v11/commands/npm-ci#ignore-scripts',
      'https://pnpm.io/cli/add',
      'https://yarnpkg.com/cli/add',
      'https://bun.sh/docs/install/lifecycle',
    ],
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP006');
  },
};
