import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const REFLECT = /headers\.get\(\s*['"`]origin['"`]\s*\)|\.header\(\s*['"`]origin['"`]\s*\)|\borigin\b/i;

export const WEB001: Rule = {
  id: 'WEB001',
  title: 'CORS allows any origin together with credentials',
  severity: 'high',
  category: 'web',
  pack: 'universal',
  docs: {
    why: "Echoing the caller's Origin with Allow-Credentials lets any website make logged-in requests to your API from a victim's browser and read the answers.",
    fix: 'Allow only your own origins (a fixed list). Send Access-Control-Allow-Credentials only for those origins.',
    verify:
      "curl -si -H 'Origin: https://evil.example' <base>/api/me | grep -i access-control   # must not echo evil.example with credentials",
    bad: "headers.set('Access-Control-Allow-Origin', request.headers.get('Origin')); headers.set('Access-Control-Allow-Credentials', 'true')",
    good: "if (ALLOWED.has(origin)) { headers.set('Access-Control-Allow-Origin', origin); headers.set('Access-Control-Allow-Credentials', 'true') }",
    refs: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#requests_with_credentials'],
  },
  review: {
    question: 'Is any origin echoed back (or *) while credentials are allowed?',
    confirm_if: 'the origin is not checked against a fixed list',
    dismiss_if: 'the origin is checked against an allowlist before it is echoed',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      if (!/credentials/i.test(text)) continue;
      // hono cors({ origin: (o) => o, credentials: true }) or origin: '*'
      for (const c of model.calls) {
        if (c.callee !== 'cors' || c.args[0]?.k !== 'obj') continue;
        const o = c.args[0];
        const ki = o.keys!.indexOf('origin');
        const ci = o.keys!.indexOf('credentials');
        if (ci < 0 || o.parts![ci].text !== 'true') continue;
        const ov = ki >= 0 ? o.parts![ki] : null;
        if (!ov) continue;
        const reflects =
          (ov.k === 'fn' && /=>\s*\(?\s*(o|origin)\s*\)?\s*[,)}]?$/.test(ov.text.replace(/\s+/g, ' ').trim())) ||
          /^\(?\s*(o|origin)\s*\)?\s*=>\s*(o|origin)$/.test(ov.text.replace(/\s+/g, ''));
        if (reflects || ov.value === '*')
          out.push({
            rule: 'WEB001',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: 'cors()',
            status: reflects ? 'confirmed' : 'needs_review',
          });
      }
      // manual headers
      const setOrigin = model.calls.filter(
        c =>
          /\.(set|append)$|^c\.header$/.test(c.callee) && /^access-control-allow-origin$/i.test(c.args[0]?.value ?? ''),
      );
      const propOrigin = model.props.filter(pr => /^access-control-allow-origin$/i.test(pr.key));
      const hasCred =
        model.calls.some(
          c => /^access-control-allow-credentials$/i.test(c.args[0]?.value ?? '') && /true/.test(c.args[1]?.text ?? ''),
        ) || model.props.some(pr => /^access-control-allow-credentials$/i.test(pr.key) && /true/.test(pr.value.text));
      if (!hasCred) continue;
      for (const s of [
        ...setOrigin.map(c => ({ v: c.args[1], line: c.line, fnId: c.fnId })),
        ...propOrigin.map(pr => ({ v: pr.value, line: pr.line, fnId: pr.fnId })),
      ]) {
        if (!s.v) continue;
        if (s.v.k === 'str' && s.v.value !== '*') continue;
        const fn = model.functions[s.fnId - 1];
        const fnText = fn ? text.slice(fn.start, fn.end) : text;
        if (s.v.k !== 'str' && !REFLECT.test(s.v.text)) continue;
        if (
          s.v.k !== 'str' &&
          /ALLOWED|allow(ed)?(Origins|List)|\.includes\(\s*origin|\.has\(\s*origin|origin\s*===\s*['"`]https|endsWith\(/i.test(
            fnText,
          )
        )
          continue;
        out.push({
          rule: 'WEB001',
          project: p.root,
          file,
          line: s.line,
          evidence: lineOf(ctx, file, s.line),
          anchor: 'manual',
          status: s.v.k === 'str' ? 'needs_review' : 'confirmed',
        });
      }
    }
    return out;
  },
};
