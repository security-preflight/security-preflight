import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { routeText } from '../helpers';

export const AI001: Rule = {
  id: 'AI001',
  title: 'Model tool calls that change data run with no server-side check of the caller',
  severity: 'high',
  category: 'ai',
  pack: 'universal',
  experimental: true,
  note: 'Linking a tool definition to the code that executes it is not reliable yet; this rule only looks for tool use plus writes on routes with no guard.',
  docs: {
    why: "A prompt can be steered by anyone who can send text to the model (prompt injection). If the model's tool calls write data, spend money or send messages without checking who asked, the attacker gets those powers.",
    fix: 'Run every tool with the permissions of the verified caller, check each action server-side, and require confirmation for destructive actions.',
    verify:
      'Ask the assistant, as an anonymous user, to perform an admin action: it must be refused by the server, not just by the prompt.',
    bad: "tools: [{ name: 'refund', … }] … if (call.name === 'refund') await refund(call.args.orderId)",
    good: "if (call.name === 'refund') { if (!session.isAdmin) throw new Error('not allowed'); … }",
    refs: ['https://owasp.org/www-project-top-10-for-large-language-model-applications/'],
  },
  review: {
    question: 'Can an unauthenticated caller make the model run a tool that changes data?',
    confirm_if: 'tools with writes run with no check of the caller',
    dismiss_if: 'the tools only read, or each checks the verified caller',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status !== 'none_found') continue;
      if (!r.effects.some(e => e.startsWith('paid_api:')) || !r.effects.some(e => /write|email|sms/.test(e))) continue;
      const t = routeText(ctx, r);
      if (!/\btools\s*:|tool_calls|function_call|toolChoice|tool_choice/.test(t)) continue;
      out.push({
        rule: 'AI001',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path}: model tools with writes, no guard`,
        anchor: r.path,
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
