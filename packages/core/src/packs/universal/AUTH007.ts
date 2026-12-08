import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const SESSION_NAME = /(session|sess|sid|token|auth|jwt|login|remember|admin|staff|user)/i;

export const AUTH007: Rule = {
  id: 'AUTH007',
  title: 'Session cookie set without HttpOnly, Secure or SameSite',
  severity: 'medium',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Without HttpOnly any script on the page (including injected script) can read the session. Without Secure it can travel over plain HTTP. Without SameSite other sites can send it along with forged requests.',
    fix: 'Set the session cookie with HttpOnly; Secure; SameSite=Lax (or Strict) and a Path.',
    verify: 'curl -si <base>/login … | grep -i set-cookie   # shows HttpOnly; Secure; SameSite',
    bad: "headers.set('Set-Cookie', `session=${token}; Path=/`)",
    good: "headers.set('Set-Cookie', `session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`)",
    refs: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#security'],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        let cookieText = '';
        let name = '';
        if (
          /(headers|header|res\.headers)\.(set|append)$|^c\.header$/.test(c.callee) &&
          /^set-cookie$/i.test(c.args[0]?.value ?? '')
        ) {
          cookieText = c.args[1]?.text ?? '';
          name = /^[`'"]?\s*([\w.-]+)=/.exec(cookieText)?.[1] ?? '';
        } else if (/^(setCookie|setSignedCookie)$/.test(c.callee)) {
          name = c.args[1]?.value ?? '';
          const opts = c.args[c.callee === 'setSignedCookie' ? 4 : 3];
          cookieText = opts ? opts.text : '';
          const lower = cookieText.toLowerCase();
          const miss = ['httponly', 'secure', 'samesite'].filter(k => !lower.includes(k));
          if (name && SESSION_NAME.test(name) && miss.length)
            out.push({
              rule: 'AUTH007',
              project: p.root,
              file,
              line: c.line,
              evidence: lineOf(ctx, file, c.line),
              anchor: name,
              status: 'confirmed',
              title: `Cookie ${name} is set without ${miss.join(', ')}`,
            });
          continue;
        } else continue;
        if (!name || !SESSION_NAME.test(name)) continue;
        if (/max-age=0|expires=thu, 01 jan 1970/i.test(cookieText)) continue;
        const lower = cookieText.toLowerCase();
        // cookie attributes may come from a helper variable: only judge literal templates
        if (!/^[`'"]/.test(cookieText.trim())) continue;
        const miss = ['httponly', 'secure', 'samesite'].filter(k => !lower.includes(k));
        if (miss.length)
          out.push({
            rule: 'AUTH007',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: name,
            status: 'confirmed',
            title: `Cookie ${name} is set without ${miss.join(', ')}`,
          });
      }
    }
    return out;
  },
};
