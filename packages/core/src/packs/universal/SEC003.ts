import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { secretHits, ENV_FILE, ENV_EXAMPLE } from './secret-scan';
import { SECRET_NAME, NOT_SECRET_NAME } from '../../util/secrets';

const PUBLIC_PREFIX = /\b(NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)([A-Z0-9_]+)/g;

export const SEC003: Rule = {
  id: 'SEC003',
  title: 'Secret reachable by the browser',
  severity: 'critical',
  category: 'secrets',
  pack: 'universal',
  allFiles: true,
  docs: {
    why: 'Files in a public directory and variables with a public prefix are shipped to every visitor. Anyone can open the page source or the bundle and copy the key.',
    fix: 'Move the call that needs the key to the server (a Worker route) and keep the key in a server-side secret. Rotate the exposed key.',
    steps: [
      'Rotate the key.',
      'Remove it from the public file or rename the variable without the public prefix.',
      'Call the provider from a server route that checks who is asking.',
    ],
    verify: 'Build the site and search the output for the key prefix: nothing is found.',
    bad: 'VITE_OPENAI_API_KEY=sk-… used in client code',
    good: 'The browser calls /api/chat; the Worker calls OpenAI with env.OPENAI_API_KEY.',
    refs: [],
  },
  review: {
    question: 'Is this value a real credential shipped to the browser?',
    confirm_if: 'it grants access to an account or paid API',
    dismiss_if: 'it is a key meant for browsers (publishable, restricted by referrer) or a test value',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const h of secretHits(ctx, p)) {
      if (!h.isPublic) continue;
      out.push({
        rule: 'SEC003',
        project: p.root,
        file: h.file,
        line: h.line,
        evidence: h.evidence,
        group: `${h.type}:${h.name ?? ''}`,
        anchor: `${h.type}:${h.name ?? ''}`,
        status: h.confirmed ? 'confirmed' : 'needs_review',
        severity: h.confirmed ? 'critical' : 'high',
        title: `${h.label} in a file served to browsers`,
      });
    }
    // public-prefixed variables whose name looks secret
    for (const file of p.files) {
      if (!(ENV_FILE.test(file) && !ENV_EXAMPLE.test(file)) && !/\.(m?[jt]sx?|vue|svelte|astro)$/.test(file)) continue;
      const t = ctx.text(file);
      if (!t || !/(NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)/.test(t)) continue;
      const lines = t.split(/\r?\n/);
      const seen = new Set<string>();
      lines.forEach((ln, i) => {
        PUBLIC_PREFIX.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = PUBLIC_PREFIX.exec(ln))) {
          const rest = m[2];
          const name = m[1] + rest;
          if (
            !SECRET_NAME.test(rest) ||
            NOT_SECRET_NAME.test(rest) ||
            /ANON_KEY|PUBLISHABLE|SITE_KEY|^PUBLIC_KEY$|MAPS?_KEY|FIREBASE_API_KEY/.test(name) ||
            rest === 'KEY'
          )
            continue;
          // in code, only real reads of the variable count (not the name inside a string or a doc)
          if (
            !ENV_FILE.test(file) &&
            !new RegExp(`(process\\.env|import\\.meta\\.env|env)\\.${name}\\b|\\[['"\`]${name}['"\`]\\]`).test(ln)
          )
            continue;
          if (seen.has(name)) continue;
          seen.add(name);
          if (ENV_FILE.test(file) && !new RegExp(`^\\s*${name}\\s*=\\s*\\S`).test(ln)) continue;
          out.push({
            rule: 'SEC003',
            project: p.root,
            file,
            line: i + 1,
            evidence: ENV_FILE.test(file) ? `${name}=[REDACTED]` : ln.trim().slice(0, 200),
            group: name,
            anchor: name,
            status: 'needs_review',
            severity: 'critical',
            title: `Secret-looking variable ${name} has a public prefix`,
            review: {
              question: `${name} is bundled into client code by its prefix. Is it a secret?`,
              confirm_if: 'it is a server key (secret, service role, private API key)',
              dismiss_if: 'it is a key designed for browsers (publishable, anon, restricted)',
            },
          });
        }
      });
    }
    return out;
  },
};
