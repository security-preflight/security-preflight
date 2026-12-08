import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

export const CF004: Rule = {
  id: 'CF004',
  title: 'Cloudflare Access identity headers trusted without validating the Access token',
  severity: 'high',
  category: 'auth',
  pack: 'cloudflare',
  docs: {
    why: 'Cf-Access-Authenticated-User-Email is only trustworthy on requests that came through Access. On workers.dev, preview URLs or a path Access does not cover, anyone can send the header.',
    fix: "Validate the Cf-Access-Jwt-Assertion header against your team's certs (https://<team>.cloudflareaccess.com/cdn-cgi/access/certs) and the application AUD, then read the email from the verified token.",
    verify:
      "curl -s -o /dev/null -w '%{http_code}' -H 'Cf-Access-Authenticated-User-Email: admin@example.com' https://<worker>.workers.dev/<admin path>   # expect 401/403",
    bad: "const email = request.headers.get('cf-access-authenticated-user-email'); if (ADMINS.includes(email)) …",
    good: "const { payload } = await jwtVerify(request.headers.get('cf-access-jwt-assertion'), JWKS, { issuer: TEAM, audience: AUD })",
    refs: ['https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/'],
  },
  review: {
    question:
      'Is the Access JWT validated before this header is trusted, and can the Worker be reached without Access (workers.dev, preview URLs, uncovered paths)?',
    confirm_if: 'the header is trusted and no JWT validation exists',
    dismiss_if: 'the JWT is validated against the team certs and AUD',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    const files = serverFiles(ctx, p);
    const validates = files.some(
      ({ file }) =>
        /cf-access-jwt-assertion/i.test(ctx.text(file) ?? '') &&
        /jwtVerify|createRemoteJWKSet|cdn-cgi\/access\/certs|crypto\.subtle\.verify/i.test(ctx.text(file) ?? ''),
    );
    if (validates) return out;
    for (const { file, model } of files) {
      for (const c of model.calls) {
        if (!/(headers\.get|\.header)$/.test(c.callee)) continue;
        if (!/^cf-access-authenticated-user-(email|id)$/i.test(c.args[0]?.value ?? '')) continue;
        out.push({
          rule: 'CF004',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: 'access-email',
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
