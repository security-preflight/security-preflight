import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

const RESPOND = /^(c\.json|c\.text|Response\.json|json|jsonResponse|new Response|err|error|fail|res\.json|res\.send)$/;
const DETAIL =
  /\b(e|err|error|ex|exception)\.(stack|message)\b|String\(\s*(e|err|error|ex)\s*\)|`\$\{\s*(e|err|error|ex)\s*\}`|\b(e|err|error)\s*\?\.\s*(message|stack)/;

export const WEB003: Rule = {
  id: 'WEB003',
  title: 'Error details returned to callers',
  severity: 'low',
  category: 'web',
  pack: 'universal',
  docs: {
    why: 'Raw exception messages and stack traces tell an attacker your table names, SQL, file paths and library versions, which makes other attacks easier.',
    fix: 'Log the error on the server and return a short generic message with a request id.',
    verify: 'Trigger an error (bad input) and read the response: no stack, SQL or internal message.',
    bad: 'catch (e) { return c.json({ error: e.message }, 500) }',
    good: "catch (e) { console.error('save failed', e); return c.json({ error: 'Something went wrong' }, 500) }",
    refs: [],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!RESPOND.test(c.callee)) continue;
        const a = c.args[0];
        if (!a || !DETAIL.test(a.text)) continue;
        // errors of the app's own classes (if (e instanceof InputError) …) carry messages written for callers
        if (/instanceof\s+\w+/.test(lineOf(ctx, file, c.line))) continue;
        out.push({
          rule: 'WEB003',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: 'err',
          status: 'confirmed',
        });
      }
    }
    return out;
  },
};
