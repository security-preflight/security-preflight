import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';
import { bindingNames, callEffects } from '../../surface/effects';

const CAP =
  /max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxOutputTokens|\.slice\(|\.substring\(|truncate|clip|MAX_(INPUT|CHARS|LEN)/;

export const COST004: Rule = {
  id: 'COST004',
  title: 'AI call with caller-controlled input and no size or token cap',
  severity: 'low',
  category: 'cost',
  pack: 'universal',
  docs: {
    why: 'Without caps, one request can send a huge prompt or ask for a very long answer, and the bill scales with it.',
    fix: "Truncate caller text to a maximum length and set max_tokens (or the provider's equivalent) on every call.",
    verify: 'Send a 1 MB prompt: the server truncates or refuses it, and answers are bounded.',
    bad: "await env.AI.run('@cf/meta/llama-3-8b-instruct', { prompt: body.text })",
    good: 'await env.AI.run(model, { prompt: String(body.text).slice(0, 4000), max_tokens: 512 })',
    refs: [],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const b = bindingNames(ctx, file);
      const text = ctx.text(file) ?? '';
      for (const c of model.calls) {
        const eff = callEffects(ctx, model, c, b).filter(e => e.startsWith('paid_api:'));
        if (!eff.length) continue;
        if (!c.args.some(a => classify(model, a, c.fnId) === 'tainted')) continue;
        const fn = model.functions[c.fnId - 1];
        const fnText = fn ? text.slice(fn.start, fn.end) : c.text;
        if (CAP.test(fnText)) continue;
        out.push({
          rule: 'COST004',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: c.callee,
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
