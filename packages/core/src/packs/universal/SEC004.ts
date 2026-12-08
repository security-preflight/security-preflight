import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import ignore from 'ignore';
import { dirOf, under } from '../../project/detect';
import { ENV_EXAMPLE } from './secret-scan';

const SECRET_FILE =
  /(^|\/)(\.env(\.[\w.-]+)?|\.?secrets\.(json|ya?ml|toml)|\.dev\.vars(\.[\w.-]+)?|[^/]+\.(pem|key|p8|p12|pfx|keystore|jks)|id_(rsa|ed25519|ecdsa)|credentials\.json|[^/]*service[-_]?account[^/]*\.json|[^/]*firebase-adminsdk[^/]*\.json|\.npmrc|\.pypirc)$/i;

export const SEC004: Rule = {
  id: 'SEC004',
  title: 'Secret file tracked by git or not ignored',
  severity: 'high',
  category: 'secrets',
  pack: 'universal',
  allFiles: true,
  docs: {
    why: 'Files such as .env, .dev.vars, private keys and service-account JSON hold credentials. Once committed they spread to every clone, fork and backup.',
    fix: 'Add the file to .gitignore. If it was committed, remove it from the index (git rm --cached) and rotate every value it held.',
    steps: [
      'Add the pattern to .gitignore.',
      'git rm --cached <file> if it is tracked.',
      'Rotate the credentials it contains.',
    ],
    verify: 'git check-ignore -v <file> prints the matching rule, and git ls-files <file> prints nothing.',
    bad: '.dev.vars committed to the repository',
    good: '.dev.vars listed in .gitignore; .dev.vars.example committed with empty values',
    refs: ['https://developers.cloudflare.com/workers/configuration/secrets/#local-development-with-secrets'],
  },
  review: {
    question:
      'This secret-looking file is not covered by .gitignore and there is no git repository yet. Will it be committed?',
    confirm_if: 'the folder will become a repository or is copied elsewhere',
    dismiss_if: 'the file holds no credentials',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    const tracked = ctx.source.trackedFiles();
    const candidates = p.files.filter(
      f => SECRET_FILE.test(f) && !ENV_EXAMPLE.test(f) && !/(^|\/)(node_modules|vendor)\//.test(f),
    );
    if (!candidates.length) return out;
    // .gitignore matchers per directory
    const gi = new Map<string, ReturnType<typeof ignore>>();
    for (const f of ctx.files)
      if (/(^|\/)\.gitignore$/.test(f)) {
        const t = ctx.text(f);
        if (t !== null) gi.set(dirOf(f), ignore().add(t));
      }
    const ignored = (f: string) => {
      for (const [d, ig] of gi) {
        if (!under(f, d)) continue;
        const rel = d === '.' ? f : f.slice(d.length + 1);
        try {
          if (ig.ignores(rel)) return true;
        } catch {
          /* invalid path for ignore lib */
        }
      }
      return false;
    };
    const gitIgnored = ctx.source.ignoredFiles?.(candidates) ?? null;
    for (const f of candidates) {
      if (/\.npmrc$/.test(f)) {
        const t = ctx.text(f) ?? '';
        if (!/_authToken\s*=\s*[^$\s]/.test(t)) continue;
      }
      if (/\.json$/.test(f) && /credentials|service|firebase/i.test(f)) {
        const t = ctx.text(f) ?? '';
        if (!/private_key|keystorePassword|"password"|client_secret/i.test(t)) continue;
      }
      if (/\.key$/.test(f)) {
        const t = ctx.text(f) ?? '';
        if (t && !/PRIVATE KEY|^[A-Za-z0-9+/=_-]{20,}\s*$/.test(t)) continue;
      }
      const isTracked = tracked ? tracked.has(f) : false;
      if (isTracked) {
        out.push({
          rule: 'SEC004',
          project: p.root,
          file: f,
          line: 1,
          evidence: `${f} is tracked by git`,
          anchor: f,
          status: 'confirmed',
          title: 'Secret file is committed to git',
        });
      } else if (gitIgnored ? !gitIgnored.has(f) : !ignored(f)) {
        out.push({
          rule: 'SEC004',
          project: p.root,
          file: f,
          line: 1,
          evidence: `${f} is not covered by .gitignore`,
          anchor: f,
          status: tracked ? 'confirmed' : 'needs_review',
          title: tracked
            ? 'Secret file is not ignored by git (the next git add commits it)'
            : 'Secret file is not ignored (no git repository found)',
        });
      }
    }
    return out;
  },
};
