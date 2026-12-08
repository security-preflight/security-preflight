import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';
import { bindingNames } from '../../surface/effects';

export const DATA002: Rule = {
  id: 'DATA002',
  title: 'Storage key built from request input with no per-user prefix',
  severity: 'medium',
  category: 'data',
  pack: 'universal',
  docs: {
    why: "When the caller chooses the whole key, they can read or overwrite other users' objects (another user's avatar, invoice or session).",
    fix: 'Build keys on the server: a fixed prefix plus the verified user or tenant id plus a random or validated name.',
    verify: "Request or upload with another user's key: the server must refuse or use a different key.",
    bad: "await env.BUCKET.put(c.req.param('key'), body)",
    good: 'await env.BUCKET.put(`u/${session.userId}/${crypto.randomUUID()}.jpg`, body)',
    refs: ['https://developers.cloudflare.com/r2/api/workers/workers-api-reference/'],
  },
  review: {
    question: 'Can a caller choose a key that belongs to someone else?',
    confirm_if: "the key is the caller's text, unprefixed and unchecked",
    dismiss_if: 'the key is validated against a pattern tied to the caller, or the bucket holds only public files',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const b = bindingNames(ctx, file);
      for (const c of model.calls) {
        const segs = c.callee.replace(/\(\)/g, '').split('.');
        const last = segs[segs.length - 1],
          recv = segs[segs.length - 2] ?? '';
        if (!/^(put|delete)$/.test(last)) continue;
        if (!(b.r2.has(recv) || (!b.kv.has(recv) && /bucket|r2|storage|media/i.test(recv)))) continue; // KV writes keyed by input are usually counters
        const k = c.args[0];
        if (!k) continue;
        if (k.k === 'tpl' && /^[\w-]+[/:]/.test(k.value ?? '')) continue; // server prefix
        if (k.k === 'str') continue;
        if (classify(model, k, c.fnId) !== 'tainted') continue;
        if (last === 'get' && b.kv.has(recv)) continue; // public reads by key are common (share links)
        const fn = model.functions[c.fnId - 1];
        const fnText = fn ? (ctx.text(file) ?? '').slice(fn.start, fn.end) : '';
        if (/KEY_RE|\.test\(\s*key\s*\)|startsWith\(|allow/i.test(fnText)) continue;
        out.push({
          rule: 'DATA002',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: c.text.slice(0, 60),
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
