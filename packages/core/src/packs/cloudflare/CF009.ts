import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

export const CF009: Rule = {
  id: 'CF009',
  title: 'Client IP taken from X-Forwarded-For',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'On Cloudflare, CF-Connecting-IP is set by the edge. X-Forwarded-For can carry values the caller added, so rate limits and allowlists keyed on it can be bypassed by sending a fake header.',
    fix: "Use request.headers.get('CF-Connecting-IP').",
    verify: "Send -H 'X-Forwarded-For: 1.2.3.4' repeatedly: the rate limit still applies.",
    bad: "const ip = request.headers.get('x-forwarded-for')",
    good: "const ip = request.headers.get('cf-connecting-ip')",
    refs: ['https://developers.cloudflare.com/fundamentals/reference/http-headers/'],
  },
  review: {
    question: 'Is this IP used for a rate limit, allowlist or audit decision?',
    confirm_if: 'it drives a limit or an access decision',
    dismiss_if: 'it is only logged, or CF-Connecting-IP is preferred and this is a fallback',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!/(headers\.get|\.header)$/.test(c.callee) || !/^x-forwarded-for$/i.test(c.args[0]?.value ?? '')) continue;
        const line = lineOf(ctx, file, c.line);
        const before = (ctx.text(file) ?? '').slice(Math.max(0, c.start - 200), c.start);
        if (/cf-connecting-ip/i.test(before + line)) continue;
        out.push({
          rule: 'CF009',
          project: p.root,
          file,
          line: c.line,
          evidence: line,
          anchor: 'xff',
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
