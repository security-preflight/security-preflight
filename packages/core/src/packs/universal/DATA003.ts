import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId, exposureOf } from '../../surface/index';
import { routeText } from '../helpers';

export const DATA003: Rule = {
  id: 'DATA003',
  title: 'Upload accepted with no size or type limit',
  severity: 'medium',
  category: 'data',
  pack: 'universal',
  docs: {
    why: 'Without limits, callers can store huge files (cost, quota) or dangerous types (HTML, SVG, executables) in your storage.',
    fix: 'Check file.size against a maximum and the type against an allowlist before storing.',
    verify: 'Upload a file over the limit and a .html file: both are refused.',
    bad: "const f = (await c.req.formData()).get('file'); await env.BUCKET.put(key, f)",
    good: "if (f.size > 5_000_000 || !ALLOWED.has(f.type)) return c.json({ error: 'file' }, 400)",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html'],
  },
  review: {
    question: "Is the uploaded file's size and type checked before it is stored?",
    confirm_if: 'neither is checked',
    dismiss_if: 'both are checked (here or in a helper)',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (!r.effects.includes('r2_write') || /^(GET|HEAD)$/.test(r.method)) continue;
      if (exposureOf(r) === 'admin') continue; // admins uploading their own media are trusted
      const t = routeText(ctx, r);
      if (!/formData\(\)|parseBody\(|arrayBuffer\(\)|request\.body|c\.req\.raw\.body/.test(t)) continue;
      const sizeOk = /\.size\b|byteLength|content-length|MAX_|max_?bytes|maxSize|limit/i.test(t);
      const typeOk =
        /\.type\b.*(startsWith|includes|test|===|has)|ALLOWED|MIME|MEDIA_TYPES|allow(ed)?Types|looksLike|magic|sniff/i.test(
          t,
        );
      if (sizeOk && typeOk) continue;
      out.push({
        rule: 'DATA003',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path} stores uploads; missing: ${[!sizeOk && 'size limit', !typeOk && 'type check'].filter(Boolean).join(', ')}`,
        anchor: `${r.method} ${r.path}`,
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
