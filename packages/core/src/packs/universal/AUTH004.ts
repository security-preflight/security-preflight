import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const ENV_SECRET =
  /^(c\.env|env|this\.env|context\.env|ctx\.env|process\.env)\.([A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD|PASS|PIN|SIGNATURE)[A-Z0-9_]*)$/;

export const AUTH004: Rule = {
  id: 'AUTH004',
  title: 'Secret compared with == or === (not constant time)',
  severity: 'medium',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'String equality stops at the first different character, so response timing leaks how much of a guess was right. Over many requests a token can be recovered.',
    fix: 'Hash both values (SHA-256) and compare with crypto.subtle.timingSafeEqual, which needs equal lengths.',
    verify: 'Read the comparison: it uses timingSafeEqual on two digests of equal length.',
    bad: "if (request.headers.get('x-api-key') !== env.API_KEY) return new Response('no', { status: 401 })",
    good: 'const [a, b] = await Promise.all([sha256(given), sha256(env.API_KEY)]); if (!crypto.subtle.timingSafeEqual(a, b)) return deny()',
    refs: ['https://developers.cloudflare.com/workers/examples/protect-against-timing-attacks/'],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const cmp of model.compares) {
        const l = cmp.left.text.trim(),
          r = cmp.right.text.trim();
        const m = ENV_SECRET.exec(l) ? [l, r] : ENV_SECRET.exec(r) ? [r, l] : null;
        if (!m) continue;
        const other = cmp.left.text.trim() === m[0] ? cmp.right : cmp.left;
        if (
          ['str', 'null', 'num', 'bool'].includes(other.k) ||
          /^(undefined|''|"")$/.test(other.text.trim()) ||
          /^typeof /.test(other.text)
        )
          continue;
        out.push({
          rule: 'AUTH004',
          project: p.root,
          file,
          line: cmp.line,
          evidence: lineOf(ctx, file, cmp.line),
          anchor: m[0],
          status: 'confirmed',
        });
      }
    }
    return out;
  },
};
