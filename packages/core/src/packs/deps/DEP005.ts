import type { Rule } from '../types';
import { depFindings } from './common';

export const DEP005: Rule = {
  id: 'DEP005',
  title: 'Possible typosquat of a popular package',
  severity: 'high',
  category: 'dependencies',
  pack: 'deps',
  docs: {
    why: 'The name is one typing mistake away from a very popular package (a changed, missing, doubled or swapped letter, different separators, or a changed scope), and it is far less used. Typosquats copy the real package and add a payload.',
    fix: 'Check which package you meant. If it is the popular one, change the name and reinstall; if this one is intended, dismiss the finding with the reason.',
    verify: 'security-preflight packages npm:<name>   # expect ok',
    bad: '"dependencies": { "crossenv": "^1.0.0" }   // a typosquat of cross-env; npm removed it and holds the name since the 2017 incident',
    good: '"dependencies": { "cross-env": "^7.0.3" }',
    refs: ['https://blog.npmjs.org/post/163723642530/crossenv-malware-on-the-npm-registry'],
  },
  review: {
    question: 'Is this the package you meant, or a mistyped name of the popular one the finding names?',
    confirm_if: 'you meant the popular package, or nobody chose this package on purpose',
    dismiss_if: 'this package is the one you chose on purpose (its repository and maintainers are the ones you expect)',
  },
  run(ctx, p, env) {
    return depFindings(ctx, p, env.deps, 'DEP005');
  },
};
