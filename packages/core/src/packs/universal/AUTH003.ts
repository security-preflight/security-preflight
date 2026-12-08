import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const DECODE = /^(jwt\.decode|jose\.decodeJwt|decodeJwt|jwtDecode|jwt_decode|decode)$/;
const VERIFY =
  /jwtVerify|jwt\.verify|verifyJwt|verifyToken|crypto\.subtle\.verify|\.verify\(|importJWK|createRemoteJWKSet|timingSafeEqual|hmac/i;

export const AUTH003: Rule = {
  id: 'AUTH003',
  title: 'JWT used without verifying its signature',
  severity: 'critical',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Decoding a JWT only reads it. Anyone can write a token with any user id or role; without checking the signature the server believes it.',
    fix: "Verify the token with the signing key or the issuer's JWKS (jose jwtVerify, or crypto.subtle.verify) and pin the algorithm. Reject on any error.",
    verify: 'Send a token with a changed payload and the old signature: the route must answer 401.',
    bad: "const payload = JSON.parse(atob(token.split('.')[1])); if (payload.role === 'admin') …",
    good: "const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] })",
    refs: ['https://datatracker.ietf.org/doc/html/rfc8725'],
  },
  review: {
    question: 'Is this decoded payload used to decide who the caller is, with no signature check before it?',
    confirm_if: 'the payload drives access and no verify call runs on the same token first',
    dismiss_if: 'the token was verified earlier in the same flow, or the payload is only displayed',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      const hasVerify = VERIFY.test(text);
      for (const c of model.calls) {
        let hit = '';
        if (DECODE.test(c.callee) && (c.callee !== 'decode' || /jwt|jose/i.test(text.slice(0, 3000))))
          hit = c.callee + '()';
        if (c.callee === 'atob' && /\.split\(\s*['"`]\.['"`]\s*\)\s*\[\s*1\s*\]/.test(c.text))
          hit = 'manual payload decode';
        if (!hit) continue;
        const fn = model.functions[c.fnId - 1];
        const fnText = fn ? text.slice(fn.start, fn.end) : '';
        if (hasVerify && VERIFY.test(fnText)) continue;
        out.push({
          rule: 'AUTH003',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: hit,
          status: 'needs_review',
          severity: hasVerify ? 'high' : 'critical',
          title: hasVerify
            ? `JWT payload decoded (${hit}); check it is verified first`
            : `JWT payload decoded with no signature check in this file (${hit})`,
        });
      }
      for (const pr of model.props) {
        if (pr.key === 'algorithms' && /['"`]none['"`]/i.test(pr.value.text))
          out.push({
            rule: 'AUTH003',
            project: p.root,
            file,
            line: pr.line,
            evidence: lineOf(ctx, file, pr.line),
            anchor: 'alg-none',
            status: 'confirmed',
            title: "JWT verification accepts alg 'none'",
          });
      }
    }
    return out;
  },
};
