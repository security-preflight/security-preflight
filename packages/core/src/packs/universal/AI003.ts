import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { publicFiles } from '../helpers';
import { AI_HOSTS } from '../../surface/effects';

export const AI003: Rule = {
  id: 'AI003',
  title: 'AI provider called from the browser (key or system prompt shipped to clients)',
  severity: 'medium',
  category: 'ai',
  pack: 'universal',
  docs: {
    why: 'Calling an AI provider from browser code needs the key in the page, and the system prompt is readable and editable by anyone.',
    fix: "Call the provider from a server route; send only the user's message from the browser.",
    verify: 'Search the built site for the provider host: it is not there.',
    bad: "fetch('https://api.openai.com/v1/chat/completions', { headers: { Authorization: 'Bearer ' + KEY } })  // in public/app.js",
    good: "fetch('/api/chat', { method: 'POST', body: JSON.stringify({ message }) })",
    refs: [],
  },
  review: {
    question: 'Does this browser file call the AI provider directly with a key?',
    confirm_if: 'it sends an Authorization or API-key header to the provider',
    dismiss_if: 'it only links to the provider or calls your own server',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const f of publicFiles(ctx, p)) {
      if (!/\.(m?js|html?)$/i.test(f)) continue;
      const t = ctx.text(f);
      if (!t) continue;
      for (const [re, name] of AI_HOSTS) {
        const m = re.exec(t);
        if (!m) continue;
        const near = t.slice(Math.max(0, m.index - 600), m.index + 1200);
        if (!/authorization|x-api-key|api[_-]?key|x-goog-api-key|bearer/i.test(near)) continue;
        const line = t.slice(0, m.index).split('\n').length;
        out.push({
          rule: 'AI003',
          project: p.root,
          file: f,
          line,
          evidence: `browser file calls ${name} with a key header`,
          anchor: name,
          status: 'needs_review',
        });
        break;
      }
    }
    return out;
  },
};
