// Bad inputs never crash the scan.
import { describe, it, expect } from 'vitest';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { NOW } from './support/fixtures';

describe('robustness', () => {
  it('survives a syntax error, a 5 MB minified file, a binary file and a broken config', () => {
    let minified = '';
    const chunk = 'var a=function(b){return b+1};var c={d:1,e:"x"};';
    while (minified.length < 5 * 1024 * 1024) minified += chunk;
    const files: Record<string, string> = {
      'wrangler.jsonc': '{ "name": "broken", "main": "src/index.ts", "vars": { "A": ',
      'src/index.ts':
        "import { x } from './util'\nexport default { fetch(req) { if (req.url === '/a' { return new Response('x') } }\nconst = ;\n",
      'src/util.ts': 'export const x = (((((\n',
      'public/vendor.min.js': minified,
      'public/image.png': '\u0089PNG\r\n\u001a\n\u0000\u0000\u0000\rIHDR' + '\u0000'.repeat(100),
      'sub/wrangler.toml': 'name = "sub"\nmain = "worker.js"\n[vars\nBROKEN = ',
      'sub/worker.js': 'export default { fetch() { return new Response("ok") } }',
    };
    const t0 = Date.now();
    const r = scan(new MemorySource(files, 'robust'), { now: NOW, config: null, experimental: true });
    expect(Date.now() - t0).toBeLessThan(20000);
    expect(r.report.schema).toBe('security-preflight.report/v1');
    expect(r.report.projects.length).toBe(2);
    // the broken source still gets text rules; nothing threw
    expect(Array.isArray(r.report.findings)).toBe(true);
  });

  it('handles CRLF files and reports forward-slash paths', () => {
    const files = {
      'wrangler.toml': 'name = "crlf"\r\nmain = "src\\\\index.js"\r\ncompatibility_date = "2026-06-01"\r\n',
      'src/index.js':
        "export default {\r\n  async fetch(request, env) {\r\n    const url = new URL(request.url)\r\n    if (url.pathname === '/api/admin/purge') {\r\n      await env.DB.prepare('DELETE FROM logs').run()\r\n      return new Response('ok')\r\n    }\r\n    return new Response('no')\r\n  }\r\n}\r\n",
    };
    const r = scan(new MemorySource(files, 'crlf'), { now: NOW, config: null });
    expect(r.routes.map(x => x.path)).toContain('/api/admin/purge');
    for (const f of r.report.findings) expect(f.location.file.includes('\\')).toBe(false);
    const route = r.routes.find(x => x.path === '/api/admin/purge')!;
    expect(route.line).toBe(4);
  });
});
