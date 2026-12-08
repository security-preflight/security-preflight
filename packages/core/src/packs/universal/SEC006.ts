import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const LOG = /^console\.(log|info|warn|error|debug)$/;
const WHOLE_ENV = /^(c\.env|env|context\.env|process\.env)$/;
const SENSITIVE_ID =
  /^(password|passwd|pwd|pin|token|accessToken|refreshToken|apiKey|api_key|secret|authorization|authHeader|bearer|sessionToken|otp|cookie)$/i;

export const SEC006: Rule = {
  id: 'SEC006',
  title: 'Secrets written to logs',
  severity: 'medium',
  category: 'secrets',
  pack: 'universal',
  docs: {
    why: 'Logs are kept, searched and shared (Workers Logs, tail sessions, log drains). A secret in a log line is readable by everyone with log access.',
    fix: 'Log a fact about the value (present, length, last 4 characters), never the value. Do not log env objects, auth headers or request bodies on auth routes.',
    verify: 'Trigger the code path with wrangler tail running and confirm no secret appears.',
    bad: "console.log('auth', request.headers.get('authorization'))",
    good: "console.log('auth header present', !!request.headers.get('authorization'))",
    refs: ['https://developers.cloudflare.com/workers/observability/logs/workers-logs/'],
  },
  review: {
    question: 'Does this log line print a secret value?',
    confirm_if: 'the logged value is a password, token, key or the env object',
    dismiss_if: 'only a boolean, a count or an id is logged',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!LOG.test(c.callee)) continue;
        let why = '';
        for (const a of c.args) {
          const t = a.text.trim();
          if (/^(!!|!|Boolean\(|typeof\s)/.test(t) || /\.(length|size)$/.test(t)) continue;
          if (WHOLE_ENV.test(t)) {
            why = 'env object';
            break;
          }
          if (
            /headers\.get\(\s*['"`](authorization|cookie|x-api-key)['"`]\)|\.header\(\s*['"`](authorization|cookie)['"`]\)/i.test(
              t,
            )
          ) {
            why = 'auth header';
            break;
          }
          if (a.k === 'id' && SENSITIVE_ID.test(a.name ?? '')) {
            why = a.name!;
            break;
          }
          if (a.k === 'obj' && a.keys?.some(k => SENSITIVE_ID.test(k))) {
            const k = a.keys.find(k2 => SENSITIVE_ID.test(k2));
            const v = a.parts?.[a.keys.indexOf(k!)];
            if (v && v.k !== 'bool' && !/^!!|\.length$|\?\s*['"]/.test(v.text)) {
              why = k!;
              break;
            }
          }
          if (/^(c\.)?env\.[A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD)\b/.test(t) && !/\.length|!!/.test(t)) {
            why = t;
            break;
          }
        }
        if (!why) continue;
        out.push({
          rule: 'SEC006',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: c.text,
          status: 'needs_review',
          title: `Possible secret in a log line (${why})`,
        });
      }
    }
    return out;
  },
};
