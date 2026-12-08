import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const NAME =
  /(token|otp|session_?id|sessionid|\bsid\b|secret|api_?key|apikey|reset_?code|resetcode|invite_?code|nonce|passcode|verification_?code|magic|code|pin)$/i;
const NOT =
  /(color|colour|delay|jitter|index|idx|offset|retry|backoff|filename|file_?name|cache_?bust|request_?id|trace|ms$|seconds$|percent|ratio|sample|position|x$|y$|angle|width|height|size|count|shuffle|status_?code|zip_?code|postal_?code|country_?code|lang|currency|promo|discount_?code|qr_?code|short_?code|colorcode|errorcode)/i;

export const AUTH006: Rule = {
  id: 'AUTH006',
  title: 'Math.random() or a timestamp used to make a security token',
  severity: 'high',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Math.random() and Date.now() are predictable. Tokens, OTPs, session ids and reset codes made from them can be guessed.',
    fix: 'Use crypto.getRandomValues() or crypto.randomUUID() for anything that grants access.',
    verify: 'Read the token generator: it uses crypto.getRandomValues or crypto.randomUUID.',
    bad: 'const otp = Math.floor(100000 + Math.random() * 900000)',
    good: 'const otp = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0")',
    refs: ['https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues'],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const v of model.vars) {
        if (!v.init || v.kind === 'param') continue;
        const name = v.name.split('.').pop()!;
        if (!NAME.test(name) || NOT.test(name)) continue;
        const t = v.init.text;
        const encl = model.functions[v.fnId - 1]?.name ?? '';
        if (/lock|lease|mutex|dedupe|trace|jitter|retry/i.test(encl)) continue;
        const fnRandom =
          v.init.k === 'call' && /random|rand|gen|make|create/i.test(v.init.name ?? '')
            ? helperUsesMathRandom(model, v.init.name ?? '')
            : false;
        if (!/Math\.random\(\)/.test(t) && !/Date\.now\(\)\.toString\(36\)/.test(t) && !fnRandom) continue;
        out.push({
          rule: 'AUTH006',
          project: p.root,
          file,
          line: v.line,
          evidence: lineOf(ctx, file, v.line),
          anchor: name,
          status: 'confirmed',
          title: `${name} is made with Math.random() or a timestamp`,
        });
      }
    }
    return out;
    function helperUsesMathRandom(model: any, name: string): boolean {
      const fn = model.functions.find((f: any) => f.name === name.replace(/\(\)$/, ''));
      if (!fn) return false;
      return (
        model.calls.some((c: any) => c.callee === 'Math.random' && c.start >= fn.start && c.end <= fn.end) &&
        !model.calls.some(
          (c: any) => /getRandomValues|randomUUID|randomBytes/.test(c.callee) && c.start >= fn.start && c.end <= fn.end,
        )
      );
    }
  },
};
