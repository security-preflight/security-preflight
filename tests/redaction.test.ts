// No secret value appears in any output format (tested with generated fake secrets).
import { describe, it, expect } from 'vitest';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { formatText, formatMarkdown, formatSarif, formatMap } from '../packages/core/src/report/format';
import { toSurfaceEntry } from '../packages/core/src/surface/index';
import { FAKE, FAKE_TYPES } from './support/fake';
import { NOW } from './support/fixtures';
import { redact } from '../packages/core/src/util/secrets';

function project(): { files: Record<string, string>; secrets: string[] } {
  const secrets: string[] = [];
  const v = (t: string) => {
    const s = FAKE[t]();
    secrets.push(s.replace(/\\n/g, '\n'));
    return s;
  };
  const lines = FAKE_TYPES.filter(t => t !== 'hex32').map((t, i) => `const ${t.toUpperCase()}_KEY_${i} = '${v(t)}'`);
  const pw = 'Zebra' + 'Quartz' + '42!';
  secrets.push(pw);
  const files: Record<string, string> = {
    'wrangler.jsonc': JSON.stringify(
      {
        name: 'leaky',
        main: 'src/index.ts',
        compatibility_date: '2026-06-01',
        assets: { directory: './public' },
        vars: { STRIPE_SECRET_KEY: v('stripe_live'), API_TOKEN: v('generic'), DATABASE_URL: v('dburl') },
      },
      null,
      2,
    ),
    'src/index.ts': [
      ...lines,
      `const fallback = env.JWT_SECRET || '${v('generic')}'`,
      `export default { async fetch(request, env) {`,
      `  if (request.headers.get('x-pass') === '${pw}') return new Response('ok')`,
      `  const body = await request.json(); if (body.password === '${pw}') return new Response('admin')`,
      `  console.log('key', '${v('openai')}')`,
      `  return new Response(JSON.stringify(env))`,
      `} }`,
    ].join('\n'),
    'public/app.js': `const k = '${v('openai')}'\nconst s = '${v('service_role')}'\n`,
    'public/.env': `SECRET_KEY=${v('stripe_live')}\n`,
    '.env': `OPENAI_API_KEY=${v('openai')}\nPASSWORD=${pw}\n`,
    'docs/setup.md': `Use the key ${v('anthropic')} and ${v('github')} and a db at ${v('dburl')}\n`,
    'scripts/seed.sh': `export STRIPE=${v('stripe_live')}\ncurl -H "Authorization: Bearer ${v('groq')}"\n`,
  };
  return { files, secrets };
}

describe('redaction', () => {
  const { files, secrets } = project();
  const result = scan(new MemorySource(files, 'leaky'), {
    now: NOW,
    config: null,
    experimental: true,
    surfaceFull: true,
  });
  const outputs: Record<string, string> = {
    json: JSON.stringify(result.report),
    text: formatText(result.report),
    md: formatMarkdown(result.report),
    sarif: formatSarif(result.report),
    map: formatMap(result.routes.map(toSurfaceEntry)),
  };
  it('finds the secrets', () => {
    const rules = new Set(result.report.findings.map(f => f.rule));
    for (const r of ['SEC001', 'SEC003', 'CF001', 'CF003', 'SEC002', 'AUTH009']) expect(rules.has(r), r).toBe(true);
  });
  for (const [fmt, out] of Object.entries(outputs)) {
    it(`never prints a secret value in ${fmt}`, () => {
      for (const s of secrets) {
        expect(out.includes(s), `${fmt} leaks a ${s.slice(0, 6)}… value`).toBe(false);
        // also no long fragment of it
        if (s.length > 24) expect(out.includes(s.slice(4, 24)), `${fmt} leaks part of a value`).toBe(false);
      }
    });
  }
  it('redact() masks every generated format', () => {
    for (const t of FAKE_TYPES.filter(x => x !== 'hex32' && x !== 'generic')) {
      const v = FAKE[t]().replace(/\\n/g, '\n');
      expect(redact(`x = '${v}'`).includes(v), t).toBe(false);
    }
  });
});
