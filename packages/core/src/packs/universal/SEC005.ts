import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';
import { SECRET_NAME, NOT_SECRET_NAME } from '../../util/secrets';

const RESPOND =
  /^(c\.json|c\.text|c\.html|Response\.json|json|jsonResponse|respond|ok|send|res\.json|res\.send|JSON\.stringify)$/;
const WHOLE_ENV = /^(c\.env|env|this\.env|context\.env|ctx\.env|process\.env|locals\.runtime\.env)$/;

export const SEC005: Rule = {
  id: 'SEC005',
  title: 'Environment or secrets returned to callers',
  severity: 'critical',
  category: 'secrets',
  pack: 'universal',
  docs: {
    why: 'A response that includes env, process.env or a secret variable hands every key of the app to whoever calls the route.',
    fix: 'Return only the fields the caller needs. For debugging, log on the server or return booleans such as hasStripeKey.',
    verify: 'Call the route and confirm the body contains no key, token or password.',
    bad: 'app.get("/debug", c => c.json(c.env))',
    good: 'app.get("/health", c => c.json({ ok: true, hasDb: !!c.env.DB }))',
    refs: [],
  },
  review: {
    question: 'Does this response include a secret value (not just whether it is set)?',
    confirm_if: 'the value itself is in the body',
    dismiss_if:
      'only a boolean, a masked value or a non-secret is returned. A valid dismissal says which, for example "returns only whether the key is set"',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!RESPOND.test(c.callee)) continue;
        const a = c.args.find(x => WHOLE_ENV.test(x.text.trim()) || x.k === 'obj') ?? c.args[0];
        if (!a) continue;
        if (
          WHOLE_ENV.test(a.text.trim()) ||
          (a.k === 'obj' && a.parts?.some((x, i) => a.keys?.[i] === '...' && WHOLE_ENV.test(x.text.trim())))
        ) {
          if (c.callee === 'JSON.stringify' && !/new Response|c\.(body|text)|return/.test(lineOf(ctx, file, c.line)))
            continue;
          out.push({
            rule: 'SEC005',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            status: 'confirmed',
            title: 'The whole environment object is returned in a response',
          });
          continue;
        }
        if (a.k === 'obj') {
          (a.parts ?? []).forEach(x => {
            const m = /^(?:c\.env|env|process\.env|context\.env)\.([A-Z0-9_]+)$/.exec(x.text.trim());
            if (
              !m ||
              !SECRET_NAME.test(m[1]) ||
              NOT_SECRET_NAME.test(m[1]) ||
              /INDEXNOW|PUBLIC|PUBLISHABLE|SITE_KEY|VAPID_PUB/.test(m[1])
            )
              return;
            out.push({
              rule: 'SEC005',
              project: p.root,
              file,
              line: x.line,
              evidence: lineOf(ctx, file, x.line),
              anchor: m[1],
              status: 'needs_review',
              blocking: true,
              title: `Secret ${m[1]} placed in a response body`,
            });
          });
        }
      }
    }
    return out;
  },
};
