import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';
import { isPlaceholder } from '../../util/secrets';

const CRED =
  /(^|[._])(password|passwd|pwd|pass|passcode|pin|admin_?pass\w*|admin_?key|master_?key|secret|api_?key|apikey|access_?code|admin_?token)$/i;
const ENUMISH =
  /^(true|false|none|null|undefined|string|object|number|bearer|basic|reset|set|new|expired|invalid|missing|required|changed|ok|yes|no|on|off|hidden|text|password|email|pin|otp|default|admin|user|guest|\*+|•+)$/i;

export const AUTH009: Rule = {
  id: 'AUTH009',
  title: 'Hardcoded credential compared in code',
  severity: 'critical',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'A password, PIN or key written in the code is known to everyone who sees the code, a build or a backup, and it cannot be rotated without a deploy.',
    fix: 'Store credentials hashed in the database or as a secret (wrangler secret put) and compare in constant time.',
    verify: 'Search the code for the old literal: it is gone, and the login uses a stored hash or a secret.',
    bad: "if (body.username === 'admin' && body.password === 'Hotel2024!') …",
    good: 'if (await verifyPassword(body.password, user.password_hash)) …',
    refs: [],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const cmp of model.compares) {
        const pair =
          cmp.right.k === 'str' ? [cmp.left, cmp.right] : cmp.left.k === 'str' ? [cmp.right, cmp.left] : null;
        if (!pair) continue;
        const [ref, litE] = pair;
        const nm = (ref.name ?? ref.text).replace(/\(\)$/, '');
        const last = nm.split('.').pop() ?? '';
        if (!CRED.test(last) || /typeof|\.length|\.type$|_type$|Type$/.test(ref.text)) continue;
        const v = litE.value ?? '';
        if (v.length < 3 || ENUMISH.test(v) || (isPlaceholder(v) && !/^(admin|password|1234)/i.test(v))) continue;
        const line = lineOf(ctx, file, cmp.line).split(v).join('[REDACTED]');
        out.push({
          rule: 'AUTH009',
          project: p.root,
          file,
          line: cmp.line,
          evidence: line,
          anchor: `${last}=lit`,
          status: 'confirmed',
          title: `Hardcoded ${last} compared in code`,
        });
      }
    }
    return out;
  },
};
