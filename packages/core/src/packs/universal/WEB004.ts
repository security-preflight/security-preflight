import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

export const WEB004: Rule = {
  id: 'WEB004',
  title: "Uploaded files served from the app origin with the uploader's content type",
  severity: 'medium',
  category: 'web',
  pack: 'universal',
  docs: {
    why: "If a user can upload a file typed text/html or image/svg+xml and it is served from your domain, its script runs with your site's cookies and storage (stored XSS).",
    fix: 'Decide the content type on the server from an allowlist (jpg, png, webp, pdf), send Content-Disposition: attachment for anything else, add X-Content-Type-Options: nosniff, or serve uploads from a separate domain.',
    verify:
      'Upload a .html file renamed to .png with type text/html and open its URL: the browser must not render it as a page.',
    bad: 'await env.BUCKET.put(key, file.stream(), { httpMetadata: { contentType: file.type } })',
    good: "const type = ALLOWED_TYPES[ext]; if (!type) return c.json({ error: 'type' }, 400); await env.BUCKET.put(key, body, { httpMetadata: { contentType: type } })",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html'],
  },
  review: {
    question:
      "Can the stored content type be text/html or image/svg+xml chosen by the uploader, and are files served from the app's own domain?",
    confirm_if: "the uploader's type is stored and replayed",
    dismiss_if: 'types come from a server allowlist or files are served as attachments / from another domain',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      for (const pr of model.props) {
        if (pr.key !== 'contentType') continue;
        if (!/\b(file|upload|blob|part|f)\.type\b/.test(pr.value.text)) continue;
        const fn = model.functions[pr.fnId - 1];
        const fnText = fn ? text.slice(fn.start, fn.end) : '';
        if (
          /ALLOWED|allow(ed)?Types|MEDIA_TYPES|MIME|image\/(png|jpe?g)['"`]\s*[,:\]]|startsWith\(\s*['"`]image\//.test(
            fnText,
          )
        )
          continue;
        out.push({
          rule: 'WEB004',
          project: p.root,
          file,
          line: pr.line,
          evidence: lineOf(ctx, file, pr.line),
          anchor: pr.value.text.slice(0, 40),
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
