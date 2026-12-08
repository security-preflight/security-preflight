// Shared secret scan over every text file of a project (memoised per scan).
import type { ScanContext } from '../../context';
import type { Project } from '../../project/detect';
import { findGenericSecrets, findSecretFormats } from '../../util/secrets';
import { BINARY_EXT } from '../../project/source';

/** Matches by offset only: the cache never holds a secret value. */
interface SecretFacts {
  f: Array<{ type: string; label: string; start: number; end: number; review: boolean }>;
  g?: Array<{ name: string; start: number; end: number }>;
}

function factsOf(ctx: ScanContext, file: string, t: string, needGeneric: boolean): SecretFacts {
  const c = ctx.cache;
  const d = c ? ctx.digest(file) : '';
  let facts = c ? c.getFact<SecretFacts>('secrets', d) : undefined;
  if (facts && (!needGeneric || facts.g)) {
    ctx.factHits++;
    return facts;
  }
  if (!facts)
    facts = {
      f: findSecretFormats(t).map(m => ({
        type: m.type,
        label: m.label,
        start: m.start,
        end: m.end,
        review: m.review,
      })),
    };
  if (needGeneric && !facts.g) facts.g = findGenericSecrets(t).map(g => ({ name: g.name, start: g.start, end: g.end }));
  if (c) c.setFact('secrets', d, facts);
  return facts;
}

export interface SecretHit {
  file: string;
  line: number;
  type: string;
  label: string;
  name: string | null;
  confirmed: boolean;
  evidence: string;
  isPublic: boolean;
}

export const ENV_FILE = /(^|\/)(\.(env|dev\.vars)(\.[\w.-]+)?|\.?secrets\.(json|ya?ml|toml))$/i;
const TESTISH =
  /(^|\/)(tests?|__tests__|spec|fixtures?|mocks?|e2e)\/|[._-](test|spec|mock|fixture)s?\.[\w]+$|(^|\/)[\w-]*-test\.[mc]?[jt]s$/i;
export const ENV_EXAMPLE = /\.(example|sample|template|defaults?|dist|schema)$/i;
const SKIP_FILE =
  /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Cargo\.lock|poetry\.lock|Gemfile\.lock)$|\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|woff2?|ttf|eot|mp4|mp3|wav|webm|mov|avif|heic|psd|sketch|wasm|db|sqlite)$/i;
const WRANGLER = /(^|\/)wrangler\.(toml|json|jsonc)$/;

const memo = new WeakMap<ScanContext, Map<string, SecretHit[]>>();

function lineStarts(t: string): number[] {
  const s = [0];
  for (let i = 0; i < t.length; i++) if (t.charCodeAt(i) === 10) s.push(i + 1);
  return s;
}
function lineAt(starts: number[], pos: number): number {
  let lo = 0,
    hi = starts.length - 1;
  while (lo < hi) {
    const m = (lo + hi + 1) >> 1;
    if (starts[m] <= pos) lo = m;
    else hi = m - 1;
  }
  return lo + 1;
}

export function secretHits(ctx: ScanContext, p: Project): SecretHit[] {
  let m = memo.get(ctx);
  if (!m) {
    m = new Map();
    memo.set(ctx, m);
  }
  if (m.has(p.root)) return m.get(p.root)!;
  const out: SecretHit[] = [];
  for (const file of p.files) {
    if (SKIP_FILE.test(file) || BINARY_EXT.test(file) || ENV_FILE.test(file) || WRANGLER.test(file)) continue;
    const t = ctx.text(file);
    if (!t) continue;
    const isPublic = ctx.isPublic(file);
    const minified = ctx.isMinified(file) || /\.map$/.test(file);
    // generic (name + entropy) matches in tests and test scripts are fake values far more often than not
    const needGeneric = !(minified || TESTISH.test(file));
    const facts = factsOf(ctx, file, t, needGeneric);
    const formats = facts.f.map(x => ({ ...x }));
    const generic = needGeneric
      ? (facts.g ?? []).filter(g => !/INDEXNOW|PUBLIC|PUBLISHABLE|SITE_?KEY/i.test(g.name) && g.name !== 'key')
      : [];
    if (!formats.length && !generic.length) continue;
    const starts = lineStarts(t);
    const lines = t.split('\n');
    const mk = (start: number, end: number, type: string) => {
      const ln = lineAt(starts, start);
      const ls = starts[ln - 1];
      const raw = lines[ln - 1] ?? '';
      const red = raw.slice(0, start - ls) + `[REDACTED:${type}]` + raw.slice(Math.min(raw.length, end - ls));
      const ev = red.trim();
      return { ln, ev: ev.length > 200 ? ev.slice(0, 197) + '…' : ev };
    };
    const covered: Array<[number, number]> = [];
    for (const f of formats) {
      const { ln, ev } = mk(f.start, f.end, f.type);
      const nameM = /([A-Za-z_][\w-]*)["']?\s*[:=]\s*["'`]?$/.exec(
        (lines[ln - 1] ?? '').slice(0, f.start - starts[ln - 1]),
      );
      out.push({
        file,
        line: ln,
        type: f.type,
        label: f.label,
        name: nameM?.[1] ?? null,
        confirmed: !f.review,
        evidence: ev,
        isPublic,
      });
      covered.push([f.start, f.end]);
    }
    for (const g of generic) {
      if (covered.some(([a, b]) => g.start < b && g.end > a)) continue;
      const { ln, ev } = mk(g.start, g.end, 'generic');
      out.push({
        file,
        line: ln,
        type: 'generic',
        label: `high-entropy value assigned to ${g.name}`,
        name: g.name,
        confirmed: false,
        evidence: ev,
        isPublic,
      });
    }
  }
  m.set(p.root, out);
  return out;
}
