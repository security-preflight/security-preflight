import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const PW = /(^|[._])(password|passwd|pwd|passcode)$/i;
const SLOW = /bcrypt|scrypt|argon2|pbkdf2|PBKDF2|iterations/;

export const AUTH005: Rule = {
  id: 'AUTH005',
  title: 'Passwords stored or compared in plain text or with a fast hash',
  severity: 'high',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'A database leak then reveals every password directly, or after a quick brute force of MD5/SHA hashes. People reuse passwords, so the damage spreads to other sites.',
    fix: 'Store a slow, salted hash: PBKDF2 (crypto.subtle, 100k+ iterations, random salt) on Workers, or bcrypt/argon2 on Node. Compare hashes, never plain values.',
    verify: 'Look at a stored password in the database: it is a salted hash string, not the password.',
    bad: 'if (row.password === body.password) …',
    good: 'const ok = await verifyPbkdf2(body.password, row.password_hash)',
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html'],
  },
  review: {
    question: 'Is a password compared or stored without a slow salted hash?',
    confirm_if: 'the value compared or stored is the password itself or an MD5/SHA digest of it',
    dismiss_if: 'the compared values are slow salted hashes, or this is not a user password',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      const slow = SLOW.test(text);
      for (const cmp of model.compares) {
        const l = cmp.left,
          r = cmp.right;
        const lp = PW.test(l.name ?? l.text),
          rp = PW.test(r.name ?? r.text);
        if (/\benv\./.test(l.text + ' ' + r.text)) continue; // shared secret from env: AUTH004
        if (lp && rp && l.k !== 'str' && r.k !== 'str')
          out.push({
            rule: 'AUTH005',
            project: p.root,
            file,
            line: cmp.line,
            evidence: lineOf(ctx, file, cmp.line),
            anchor: 'cmp',
            status: 'needs_review',
            title: 'Password compared as plain values',
          });
      }
      for (const c of model.calls) {
        const t = c.text;
        if (/createHash$/.test(c.callee) && /['"`](md5|sha1|sha256|sha512)['"`]/i.test(t)) {
          const after = text.slice(c.end, c.end + 120);
          if (/password|passwd|pwd|\bpass\b/i.test(after) && !slow)
            out.push({
              rule: 'AUTH005',
              project: p.root,
              file,
              line: c.line,
              evidence: lineOf(ctx, file, c.line),
              anchor: 'fasthash',
              status: 'needs_review',
              title: 'Password hashed with a fast unsalted hash',
            });
        }
        if (
          /crypto\.subtle\.digest$/.test(c.callee) &&
          /password|passwd|pwd|\bpass\b/i.test(
            c.args
              .slice(1)
              .map(a => a.text)
              .join(' '),
          ) &&
          !slow
        ) {
          out.push({
            rule: 'AUTH005',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: 'digest',
            status: 'needs_review',
            title: 'Password hashed with a single SHA digest',
          });
        }
        if (/\.prepare$/.test(c.callee)) {
          const sql = c.args[0]?.value ?? '';
          if (/where[^;]*\bpassword\s*=\s*\?/i.test(sql))
            out.push({
              rule: 'AUTH005',
              project: p.root,
              file,
              line: c.line,
              evidence: lineOf(ctx, file, c.line),
              anchor: 'sqlpw',
              status: 'needs_review',
              title: 'Password matched in SQL (stored as plain text?)',
            });
        }
      }
    }
    return out;
  },
};
