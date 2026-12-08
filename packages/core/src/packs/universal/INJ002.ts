import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const ESCAPED = /esc|escape|sanitize|encode|safe|html`|raw\(|JSON\.stringify|Number|parseInt|toFixed|\.length/i;

export const INJ002: Rule = {
  id: 'INJ002',
  title: 'HTML built from request data without escaping',
  severity: 'medium',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: "Text pasted into HTML can contain script. A crafted link then runs code in the victim's session (reflected XSS); stored text does it for everyone who views the page.",
    fix: 'Escape every value placed in HTML (& < > " \'), or use a template engine that escapes by default (hono/html, JSX).',
    verify: 'Send <script>alert(1)</script> in the field: the page shows the text, it does not run it.',
    bad: 'return c.html(`<h1>Hello ${c.req.query("name")}</h1>`)',
    good: 'return c.html(html`<h1>Hello ${c.req.query("name")}</h1>`)  // hono/html escapes',
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
  },
  review: {
    question: 'Can this value contain text a caller controls, and is it placed in HTML without escaping?',
    confirm_if: 'request or stored user text reaches the HTML unescaped',
    dismiss_if: 'the value is escaped, numeric or a constant',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        const isHtmlCall =
          /^c\.html$/.test(c.callee) || (c.callee === 'new Response' && /text\/html/i.test(c.args[1]?.text ?? ''));
        if (!isHtmlCall) continue;
        const a = c.args[0];
        if (!a || a.k !== 'tpl') continue;
        for (const part of a.parts ?? []) {
          if (ESCAPED.test(part.text)) continue;
          if (classify(model, part, c.fnId) !== 'tainted') continue;
          out.push({
            rule: 'INJ002',
            project: p.root,
            file,
            line: part.line,
            evidence: lineOf(ctx, file, part.line),
            anchor: part.text.slice(0, 60),
            status: 'needs_review',
            title: `Request data placed in HTML without escaping (${part.text.slice(0, 40)})`,
          });
          break;
        }
      }
    }
    return out;
  },
};
