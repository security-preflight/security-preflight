import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const CHECK =
  /startsWith\(\s*['"`]\/['"`]\s*\)|allow(ed)?(list|_hosts|Hosts|Origins)?|\.origin\s*(===|!==)|hostname\s*(===|!==)|isSafeRedirect|safeRedirect|validRedirect|sameOrigin/;

export const INJ003: Rule = {
  id: 'INJ003',
  title: 'Redirect to a URL taken from the request',
  severity: 'medium',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: 'An open redirect lets attackers send links on your domain that land on their phishing page, and can leak tokens placed in the URL.',
    fix: 'Redirect only to relative paths that start with a single "/" (not "//"), or to hosts in a fixed allowlist.',
    verify: 'Request the route with ?next=https://example.org: it must not redirect there.',
    bad: "return c.redirect(c.req.query('next'))",
    good: "const next = c.req.query('next') || '/'; return c.redirect(next.startsWith('/') && !next.startsWith('//') ? next : '/')",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html'],
  },
  review: {
    question: 'Can the redirect target be any URL a caller chooses?',
    confirm_if: 'the target comes from the request with no allowlist or relative-path check',
    dismiss_if: 'it is checked against an allowlist or forced to a relative path',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        let target = null;
        if (/^(c\.redirect|Response\.redirect|redirect)$/.test(c.callee)) target = c.args[0];
        else if (/headers\.set$/.test(c.callee) && /^location$/i.test(c.args[0]?.value ?? '')) target = c.args[1];
        if (!target || target.k === 'str') continue;
        // fixed origin or a relative path in front: url.origin + …, '/page?x=' + id, `${origin}/…`
        if (/^\s*(['"`]\/(?!\/)|[\w.()]*origin\b|`\$\{[^}]*origin)/i.test(target.text)) continue;
        if (
          target.k === 'bin' &&
          target.parts?.[0] &&
          (/^['"`]\/(?!\/)/.test(target.parts[0].text) || /origin/i.test(target.parts[0].text))
        )
          continue;
        if (target.k === 'tpl' && /^\//.test(target.value ?? '') && !/^\/\$\{\}/.test(target.value ?? '')) continue;
        if (classify(model, target, c.fnId) !== 'tainted') continue;
        const fn = model.functions[c.fnId - 1];
        const fnText = fn ? (ctx.text(file) ?? '').slice(fn.start, fn.end) : '';
        if (CHECK.test(fnText)) continue;
        // a signature check over the target itself: clickSig(env, id, url)
        const tv = target.k === 'id' ? target.name : null;
        if (tv && new RegExp(`(sig|sign|hmac|verify)\\w*\\([^)]*\\b${tv}\\b`, 'i').test(fnText)) continue;
        const direct = /\.req\.query\(|searchParams\.get\(/.test(target.text);
        out.push({
          rule: 'INJ003',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: target.text.slice(0, 60),
          status: direct ? 'confirmed' : 'needs_review',
        });
      }
    }
    return out;
  },
};
