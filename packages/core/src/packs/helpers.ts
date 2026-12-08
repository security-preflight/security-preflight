// Small helpers shared by rules.
import type { ScanContext } from '../context';
import type { Project } from '../project/detect';
import { under } from '../project/detect';
import type { RouteInfo } from '../surface/types';
import type { FileModel, Expr, CallSite, ReturnInfo } from '../code/model';
import { throttleOnly } from '../surface/index';
import { visibleVars } from '../surface/resolve';

export const TEST_PATH = /(^|\/)(tests?|__tests__|spec|e2e|fixtures?|__mocks__|mocks?)\//i;
export const TEST_FILE = /\.(test|spec)\.[mc]?[jt]sx?$/i;

/** Deployed server code of a project (reachable from the entry, not minified, parsed). */
export function serverFiles(ctx: ScanContext, p: Project): Array<{ file: string; model: FileModel }> {
  const out: Array<{ file: string; model: FileModel }> = [];
  for (const f of ctx.reachableFiles(p)) {
    if (TEST_PATH.test(f) || TEST_FILE.test(f)) continue;
    const m = ctx.model(f);
    if (m?.parsed) out.push({ file: f, model: m });
  }
  return out;
}

/** Client code: JavaScript and HTML in public directories. */
export function publicFiles(ctx: ScanContext, p: Project): string[] {
  return p.files.filter(f => p.publicDirs.some(d => under(f, d)) && !SERVER_IN_PUBLIC.test(f));
}

/** Server bundles that sit in an output directory but are not served to browsers. */
export const SERVER_IN_PUBLIC = /(^|\/)_worker\.js(\/|$)|(^|\/)functions\/|(^|\/)dist\/server\//;

export function lineOf(ctx: ScanContext, file: string, line: number): string {
  const l = ctx.lines(file)[line - 1] ?? '';
  const t = l.trim();
  return t.length > 200 ? t.slice(0, 197) + '…' : t;
}

export function textOf(ctx: ScanContext, file: string, start: number, end: number): string {
  return (ctx.text(file) ?? '').slice(start, end);
}

/** Text of a route's handler and the helpers it calls. */
export function routeText(ctx: ScanContext, r: RouteInfo, cap = 60000): string {
  let s = '';
  for (const ref of r.bodyRefs) {
    s += textOf(ctx, ref.file, ref.start, Math.min(ref.end, ref.start + 20000)) + '\n';
    if (s.length > cap) break;
  }
  return s;
}

export const AUTH_FLOW_PATH =
  /\/(login|log-in|signin|sign-in|signup|sign-up|register|logout|sign-out|signout|otp|verify|verification|magic|reset|forgot|password|invite|oauth|callback|auth|token|refresh|session|2fa|mfa|pin)(\/|$|-|\b)/i;
export const WEBHOOK_PATH =
  /webhook|\/hooks?(\/|$)|\/stripe(\/|$)|\/paytabs|\/paymob|\/ipn\b|\/notify(\/|$)|\/whatsapp|\/telegram|\/twilio|\/shopify|\/woo|\/paddle|\/lemon|\/polar|\/clerk|\/svix|\/resend|\/github(\/|$)|\/meta(\/|$)|\/wa-public\/hook|\/fb(\/|$)|\/ig(\/|$)/i;

export function isSafeMethod(m: string): boolean {
  return /^(GET|HEAD|OPTIONS)$/.test(m);
}
export function isWrite(r: RouteInfo): boolean {
  return r.effects.some(e => e === 'db_write' || e === 'kv_write' || e === 'r2_write');
}
export function unguarded(r: RouteInfo): boolean {
  return r.guard.status === 'none_found' || throttleOnly(r);
}
export function throttled(r: RouteInfo): boolean {
  return r.guard.kinds.includes('rate_limit') || r.guard.kinds.includes('challenge');
}
export function trustsClient(r: RouteInfo): boolean {
  return (
    r.guard.status === 'found' &&
    (r.guard.identity_source === 'client_header' || r.guard.identity_source === 'client_param')
  );
}

export const THROTTLE =
  /rate.?limit|ratelimit|\.limit\(\s*\{|turnstile|captcha|hcaptcha|recaptcha|throttle|cooldown|too.?many|attempts?\b|429/i;

/** Expression classification for injection rules. */
export type Taint = 'safe' | 'tainted' | 'unknown';
const REQ =
  /\b(c|ctx|context)\.req\.(param|query|queries|header|json|parseBody|formData|text|valid)\b|\b(req|request)\.(json|formData|text|headers\.get)\b|\bsearchParams\.get\b|\burl\.search(Params)?\b/;

export function classify(
  model: FileModel,
  e: Expr | undefined,
  fnId: number,
  depth = 0,
  seen = new Set<string>(),
): Taint {
  if (!e) return 'safe';
  if (depth > 8) return 'unknown';
  switch (e.k) {
    case 'str':
    case 'num':
    case 'bool':
    case 'null':
    case 'regex':
      return 'safe';
    case 'spread':
      return classify(model, e.parts?.[0], fnId, depth + 1, seen);
    case 'tpl':
    case 'bin':
    case 'logic':
    case 'cond':
    case 'arr':
    case 'obj': {
      if (e.k === 'bin' && /^[-*/%|&^<>]|^(<<|>>|>>>|\*\*)$/.test(e.op ?? '')) return 'safe';
      let worst: Taint = 'safe';
      const parts = e.k === 'cond' ? (e.parts ?? []).slice(1) : (e.parts ?? []);
      for (const p of parts) {
        const t = classify(model, p, fnId, depth + 1, seen);
        if (t === 'tainted') return 'tainted';
        if (t === 'unknown') worst = 'unknown';
      }
      return worst;
    }
    case 'unary':
      return /^(typeof|!|-|\+|~|void)$/.test(e.op ?? '')
        ? 'safe'
        : classify(model, e.parts?.[0], fnId, depth + 1, seen);
    case 'call': {
      const n = e.name ?? '';
      // numeric coercion and sanitisers make any input safe for interpolation
      if (
        /^(parseInt|parseFloat|Number|Math\.\w+|Boolean|int|toInt|clampInt|num)$|\.(length|toFixed|indexOf|getTime)$|placeholder|Placeholders?|escape|quoteIdent|sqlIdent|^JSON\.stringify$/i.test(
          n,
        )
      )
        return 'safe';
      if (/^(safe|sanit|clean|valid|allow|whitelist|pick)\w*$/i.test(n)) return 'safe';
      if (/\.(first|all|run|raw)$/.test(n) && /\.prepare\(/.test(e.text)) return 'unknown';
      // a call to a local helper may filter its input (propertyFields(body)): we cannot tell, unless the helper is in this
      // file and every value it returns is safe (a same-file helper trace: it only ever clears, never taints)
      if (
        /^[A-Za-z_$][\w$]*$/.test(n) &&
        !/^(String|decodeURIComponent|decodeURI|unescape|atob|structuredClone)$/.test(n)
      )
        return helperReturnsSafe(model, n, depth, seen) ? 'safe' : 'unknown';
      if (REQ.test(e.text) && !/\.join$/.test(n)) return 'tainted';
      if (/\.join$/.test(n)) {
        // ['?', '?'].join(',') or ids.map(() => '?').join(',')
        if (/=>\s*['"`]\?['"`]|\.fill\(\s*['"`]\?/.test(e.text) || /^\[['"`?,\s]+\]\.join/.test(e.text)) return 'safe';
        // xs.map(() => 'col LIKE ?').join(' OR '): every element is the same literal
        if (/\.map\(\s*\(?\s*\w*\s*\)?\s*=>\s*(['"])[^'"$`]*\1\s*\)\s*\.join\(/.test(e.text)) return 'safe';
        const base = /^([A-Za-z_$][\w$]*)/.exec(e.text)?.[1] ?? '';
        if (
          base &&
          /^[\w$]+(\.(map|filter|slice|concat|sort|reverse)\((?:[^()]|\([^()]*\))*\))*\.join\(/.test(
            e.text.replace(/\s+/g, ' '),
          )
        )
          return classifyName(model, base, fnId, depth, seen);
        return 'unknown';
      }
      if (/^[\w$]+\.(filter|slice|concat|sort|map|repeat)$/.test(n)) {
        const base = n.split('.')[0];
        if (n.endsWith('.repeat') && /^['"`]/.test(e.text)) return 'safe';
        return classifyName(model, base, fnId, depth, seen);
      }
      if (/^['"`][^'"`]*['"`]\.repeat$/.test(n) || /^['"`][,?\s]*['"`]\.repeat\(/.test(e.text)) return 'safe';
      if (/\.(toUpperCase|toLowerCase|trim|slice|substring|replace)$/.test(n)) {
        const base = n.split('.')[0];
        if (/^\w+$/.test(base) && !/\(\)/.test(n)) return classifyName(model, base, fnId, depth, seen);
      }
      return 'unknown';
    }
    case 'id':
      return classifyName(model, e.name ?? '', fnId, depth, seen);
    case 'mem': {
      const n = e.name ?? '';
      // lookups in constant tables are allowlists: SORTS[q] or { new: 'a', old: 'b' }[q]
      if (/^[A-Z][A-Z0-9_]*(\.|\[|$)/.test(n)) return 'safe';
      if (/^\{(\s*['"`]?[\w-]+['"`]?\s*:\s*(['"`][^'"`]*['"`]|\d+)\s*,?)+\s*\}\s*\[/.test(e.text)) return 'safe';
      if (/\.length$/.test(n)) return 'safe';
      if (REQ.test(e.text)) return 'tainted';
      const root = n.split('.')[0];
      const prop = n.split('.')[1];
      // obj.prop where obj is a local object literal (or a choice between literals): judge that property only
      if (prop && !n.includes('[')) {
        const vs = visibleVars(model, root, fnId).filter(v => v.init && v.kind !== 'param');
        const branches = (x: Expr, d = 0): Expr[] =>
          x.k === 'cond' && d < 6 ? (x.parts ?? []).slice(1).flatMap(p => branches(p, d + 1)) : [x];
        const objs = vs.flatMap(v => (v.init!.k === 'obj' || v.init!.k === 'cond' ? branches(v.init!) : []));
        if (objs.length && objs.every(o => o.k === 'obj')) {
          let worst: Taint = 'safe';
          for (const o of objs) {
            const i = o.keys!.indexOf(prop);
            if (i < 0) {
              worst = 'unknown';
              continue;
            }
            const t = classify(model, o.parts![i], fnId, depth + 1, seen);
            if (t === 'tainted') return t;
            if (t === 'unknown') worst = 'unknown';
          }
          return worst;
        }
      }
      if (/^(body|payload|input|params|query|data|form|formData|json)$/.test(root)) {
        const vs = visibleVars(model, root, fnId);
        if (vs.some(v => v.init && REQ.test(v.init.text))) return 'tainted';
      }
      return classifyName(model, root, fnId, depth, seen) === 'tainted' ? 'tainted' : 'unknown';
    }
    case 'await':
      return classify(model, e.parts?.[0], fnId, depth + 1, seen);
    default:
      return 'unknown';
  }
}

function classifyName(model: FileModel, name: string, fnId: number, depth: number, seen: Set<string>): Taint {
  if (!name) return 'unknown';
  if (/^[A-Z][A-Z0-9_]*$/.test(name)) return 'safe';
  if (seen.has(name)) return 'safe';
  seen.add(name);
  const vs = visibleVars(model, name, fnId);
  if (!vs.length) return 'unknown';
  let worst: Taint = 'safe';
  for (const v of vs) {
    if (v.kind === 'param') {
      worst = worstOf(worst, paramFromCallers(model, name, v.fnId, depth, seen));
      continue;
    }
    if (!v.init) continue;
    if (v.key && REQ.test(v.init.text)) return 'tainted';
    const t = classify(model, v.init, v.fnId, depth + 1, seen);
    if (t === 'tainted') return 'tainted';
    if (t === 'unknown') worst = 'unknown';
  }
  return worst;
}

/** Every return of a same-file function with this name is a safe value (constants, placeholders, numbers). */
const helperMemo = new WeakMap<
  FileModel,
  { byName: Map<string, number[]>; rets: Map<number, ReturnInfo[]>; result: Map<string, boolean> }
>();

function helperReturnsSafe(model: FileModel, name: string, depth: number, seen: Set<string>): boolean {
  if (depth > 4 || seen.has('fn:' + name)) return false;
  let idx = helperMemo.get(model);
  if (!idx) {
    idx = { byName: new Map(), rets: new Map(), result: new Map() };
    for (const f of model.functions)
      if (f.name) {
        const l = idx.byName.get(f.name);
        if (l) l.push(f.id);
        else idx.byName.set(f.name, [f.id]);
      }
    for (const r of model.returns) {
      const l = idx.rets.get(r.fnId);
      if (l) l.push(r);
      else idx.rets.set(r.fnId, [r]);
    }
    helperMemo.set(model, idx);
  }
  if (idx.result.has(name)) return idx.result.get(name)!;
  const fns = idx.byName.get(name) ?? [];
  let ok = false;
  if (fns.length === 1) {
    const rets = idx.rets.get(fns[0]) ?? [];
    const s2 = new Set(seen);
    s2.add('fn:' + name);
    ok =
      rets.length > 0 &&
      rets.length <= 30 &&
      rets.every(r => r.expr !== null && classify(model, r.expr, fns[0], depth + 1, s2) === 'safe');
  }
  idx.result.set(name, ok);
  return ok;
}

function worstOf(a: Taint, b: Taint): Taint {
  return a === 'tainted' || b === 'tainted' ? 'tainted' : a === 'unknown' || b === 'unknown' ? 'unknown' : 'safe';
}

/** A parameter of a local helper: judge it by what the helper's callers in this file pass. */
function paramFromCallers(model: FileModel, name: string, fnId: number, depth: number, seen: Set<string>): Taint {
  const fn = model.functions[fnId - 1];
  if (!fn || !fn.name || depth > 5) return 'unknown';
  const idx = fn.params.indexOf(name);
  if (idx < 0) return 'unknown';
  const calls = model.calls.filter(c => c.callee === fn.name);
  if (!calls.length || calls.length > 60) return 'unknown';
  let worst: Taint = 'safe';
  for (const c of calls) {
    const a = c.args[idx];
    if (!a) continue;
    worst = worstOf(worst, classify(model, a, c.fnId, depth + 1, new Set(seen)));
    if (worst === 'tainted') return worst;
  }
  return worst;
}

export function calleeLast(c: CallSite): string {
  const s = c.callee.replace(/\(\)/g, '').split('.');
  return s[s.length - 1];
}
