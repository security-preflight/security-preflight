// Router libraries: Hono, itty-router and routers of the same shape (app.get('/x', mw, handler)).
import type { ScanContext } from '../context';
import type { CallSite, Expr, FileModel } from '../code/model';
import type { Project } from '../project/detect';
import type { Evidence } from '../schema/types';
import { fnChain, importOf, resolveFnByName, resolveFnExpr, type FnRef } from './resolve';
import { combine, libraryGuard, middlewareGuard, scanStatements, bodyStatements, type GuardHit } from './guards';
import { unwrap } from '../code/parse';
import { resolveImport } from '../project/detect';
import { effectsIn, fnEffects } from './effects';
import { callsIn } from './resolve';
import type { CodeRef } from './types';
import type { RouteInfo } from './types';

const ROUTER_NEW = /^(Hono|OpenAPIHono|Router|IttyRouter|AutoRouter|Elysia)$/;
const ROUTER_CALL = /^(Router|AutoRouter|IttyRouter)$/;
const METHODS = ['get', 'post', 'put', 'delete', 'patch', 'all', 'options', 'head'];
const REG =
  /^([A-Za-z_$][\w$]*)((?:\.[\w$]+\(\))*)\.(get|post|put|delete|patch|all|options|head|on|use|route|mount|basePath)$/;

export interface RouterDef {
  key: string;
  file: string;
  name: string;
  fnId: number;
  base: string;
  style: 'hono' | 'itty';
  start: number;
}
interface Reg {
  router: RouterDef;
  kind: 'route' | 'use' | 'mount';
  method: string;
  paths: string[];
  args: Expr[];
  call: CallSite;
}

export function findRouterDefs(ctx: ScanContext, files: string[]): Map<string, RouterDef> {
  const defs = new Map<string, RouterDef>();
  for (const file of files) {
    const m = ctx.model(file);
    if (!m?.parsed) continue;
    for (const v of m.vars) {
      if (!v.init || v.kind === 'param') continue;
      const init = v.init;
      let style: RouterDef['style'] | null = null;
      let base = '';
      if (init.k === 'new' && init.name && ROUTER_NEW.test(init.name))
        style = init.name === 'Router' || init.name === 'IttyRouter' || init.name === 'AutoRouter' ? 'itty' : 'hono';
      else if (init.k === 'call' && init.name && ROUTER_CALL.test(init.name)) {
        style = 'itty';
        const opts = init.parts?.[0];
        if (opts?.k === 'obj') {
          const i = opts.keys?.indexOf('base') ?? -1;
          if (i >= 0 && opts.parts?.[i].k === 'str') base = opts.parts[i].value ?? '';
        }
      } else if (init.k === 'call' && init.name && /\.basePath$/.test(init.name)) {
        const parentName = init.name.split('.')[0];
        const parent = [...defs.values()].find(d => d.file === file && d.name === parentName);
        if (parent || /new Hono/.test(init.text)) {
          style = 'hono';
          base = (parent?.base ?? '') + (init.parts?.[0]?.value ?? '');
        }
      }
      if (!style) continue;
      const key = `${file}#${v.name}#${v.fnId}`;
      if (!defs.has(key)) defs.set(key, { key, file, name: v.name, fnId: v.fnId, base, style, start: v.start });
    }
  }
  return defs;
}

function routerFor(
  defs: Map<string, RouterDef>,
  model: FileModel,
  file: string,
  name: string,
  fnId: number,
): RouterDef | null {
  const chain = fnChain(model, fnId);
  for (const s of chain) {
    const d = defs.get(`${file}#${name}#${s}`);
    if (d) return d;
  }
  return null;
}

function strVals(e: Expr | undefined): string[] {
  if (!e) return [];
  if (e.k === 'str') return [e.value ?? ''];
  if (e.k === 'tpl' && !e.parts?.length) return [e.value ?? ''];
  if (e.k === 'arr') return (e.parts ?? []).flatMap(strVals);
  return [];
}

function collectRegs(ctx: ScanContext, defs: Map<string, RouterDef>, files: string[]): Map<string, Reg[]> {
  const regs = new Map<string, Reg[]>();
  for (const file of files) {
    const m = ctx.model(file);
    if (!m?.parsed) continue;
    for (const call of m.calls) {
      const mm = REG.exec(call.callee);
      if (!mm) continue;
      const r = routerFor(defs, m, file, mm[1], call.fnId);
      if (!r) continue;
      const op = mm[3];
      let reg: Reg | null = null;
      if (METHODS.includes(op)) {
        const paths = strVals(call.args[0]);
        if (!paths.length) continue;
        reg = {
          router: r,
          kind:
            op === 'all' && r.style === 'itty' && paths.some(p => p.includes('*')) && call.args.length === 2
              ? 'use'
              : 'route',
          method: op.toUpperCase(),
          paths,
          args: call.args.slice(1),
          call,
        };
        if (op === 'all' && r.style === 'itty' && reg.kind === 'use') reg.args = call.args.slice(1);
      } else if (op === 'on') {
        const methods = strVals(call.args[0]);
        const paths = strVals(call.args[1]);
        if (!paths.length) continue;
        reg = {
          router: r,
          kind: 'route',
          method: methods.join(',').toUpperCase() || 'ANY',
          paths,
          args: call.args.slice(2),
          call,
        };
      } else if (op === 'use') {
        const paths = strVals(call.args[0]);
        reg = {
          router: r,
          kind: 'use',
          method: 'ANY',
          paths: paths.length ? paths : ['*'],
          args: paths.length ? call.args.slice(1) : call.args,
          call,
        };
      } else if (op === 'route' || op === 'mount') {
        const paths = strVals(call.args[0]);
        if (!paths.length || !call.args[1]) continue;
        reg = { router: r, kind: 'mount', method: 'ANY', paths, args: [call.args[1]], call };
      }
      if (!reg) continue;
      const a = regs.get(r.key) ?? [];
      a.push(reg);
      regs.set(r.key, a);
    }
  }
  for (const a of regs.values()) a.sort((x, y) => x.call.start - y.call.start);
  return regs;
}

/** The router an expression refers to (local var, import, or factory call). */
function routerOfExpr(
  ctx: ScanContext,
  defs: Map<string, RouterDef>,
  file: string,
  e: Expr,
  fnId: number,
  depth = 0,
): RouterDef | null {
  const m = ctx.model(file);
  if (!m || depth > 5) return null;
  if (e.k === 'id' && e.name) {
    const local = routerFor(defs, m, file, e.name, fnId);
    if (local) return local;
    const imp = importOf(ctx, file, e.name);
    if (imp?.target) return exportedRouter(ctx, defs, imp.target, imp.imported, depth + 1);
    return null;
  }
  if (e.k === 'call' && e.name) {
    const nm = e.name.replace(/\(\)$/, '');
    const f = resolveFnByName(ctx, file, nm, fnId);
    if (!f) return null;
    for (const r of f.model.returns) {
      if (r.fnId !== f.fn.id || !r.expr) continue;
      const d = routerOfExpr(ctx, defs, f.file, r.expr, f.fn.id, depth + 1);
      if (d) return d;
    }
  }
  return null;
}

function exportedRouter(
  ctx: ScanContext,
  defs: Map<string, RouterDef>,
  file: string,
  exported: string,
  depth: number,
): RouterDef | null {
  const m = ctx.model(file);
  if (!m || depth > 5) return null;
  for (const ex of m.exports) {
    if (ex.exported !== exported) continue;
    if (ex.local) {
      const d = routerFor(defs, m, file, ex.local, 0);
      if (d) return d;
    }
    if (ex.expr) {
      const d = routerOfExpr(ctx, defs, file, ex.expr, 0, depth + 1);
      if (d) return d;
    }
  }
  for (const imp of m.imports) {
    if (imp.kind !== 'reexport') continue;
    for (const s of imp.specifiers)
      if (s.local === exported || s.imported === '*') {
        const t = resolveImport(file, imp.source, ctx.fileSet);
        if (t) {
          const d = exportedRouter(ctx, defs, t, s.imported === '*' ? exported : s.imported, depth + 1);
          if (d) return d;
        }
      }
  }
  return null;
}

export function joinRoute(a: string, b: string): string {
  if (!a) return b || '/';
  if (!b || b === '/') return a || '/';
  return (a.replace(/\/+$/, '') + '/' + b.replace(/^\/+/, '')).replace(/\/{2,}/g, '/');
}

export function patternMatches(pattern: string, path: string): boolean {
  if (pattern === '*' || pattern === '/*') return true;
  const re =
    '^' +
    pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\/\*$/, '(?:/.*)?')
      .replace(/\*/g, '.*')
      .replace(/:[A-Za-z_]\w*(\{[^}]*\})?\??/g, '[^/]+') +
    '/?$';
  try {
    return new RegExp(re).test(path);
  } catch {
    return false;
  }
}

interface Mw {
  file: string;
  expr: Expr;
  pattern: string;
  fnId: number;
  line: number;
}

export function extractRouterRoutes(ctx: ScanContext, project: Project): RouteInfo[] {
  const files = ctx.reachableFiles(project);
  const defs = findRouterDefs(ctx, files);
  if (!defs.size) return [];
  const regs = collectRegs(ctx, defs, files);
  // which routers are mounted by others
  const mounted = new Set<string>();
  const mountTarget = new Map<Reg, RouterDef | null>();
  for (const list of regs.values())
    for (const r of list) {
      if (r.kind !== 'mount') continue;
      const t = routerOfExpr(ctx, defs, r.router.file, r.args[0], r.call.fnId);
      mountTarget.set(r, t);
      if (t) mounted.add(t.key);
    }
  const roots = [...defs.values()].filter(d => !mounted.has(d.key) && regs.has(d.key));
  const out: RouteInfo[] = [];
  const visiting = new Set<string>();
  const walkRouter = (r: RouterDef, prefix: string, inherited: Mw[]) => {
    if (visiting.has(r.key)) return;
    visiting.add(r.key);
    const local: Array<Mw & { start: number }> = [];
    const P = joinRoute(prefix, r.base);
    for (const reg of regs.get(r.key) ?? []) {
      if (reg.kind === 'use') {
        for (const p of reg.paths)
          for (const a of reg.args)
            local.push({
              file: r.file,
              expr: a,
              pattern: p === '*' ? joinRoute(P, '*') : joinRoute(P, p),
              fnId: reg.call.fnId,
              line: reg.call.line,
              start: reg.call.start,
            });
      } else if (reg.kind === 'mount') {
        const t = mountTarget.get(reg);
        if (t)
          walkRouter(t, joinRoute(P, reg.paths[0]), [...inherited, ...local.filter(l => l.start < reg.call.start)]);
      } else {
        for (const p of reg.paths) {
          const full = joinRoute(P, p);
          const mws: Mw[] = [...inherited, ...local.filter(l => l.start < reg.call.start)].filter(l =>
            patternMatches(l.pattern, full),
          );
          const inline = reg.args
            .slice(0, -1)
            .map(a => ({ file: r.file, expr: a, pattern: full, fnId: reg.call.fnId, line: reg.call.line }));
          const handlerExpr = reg.args[reg.args.length - 1];
          out.push(buildRoute(ctx, project, r, reg, full, [...mws, ...inline], handlerExpr));
        }
      }
    }
    visiting.delete(r.key);
  };
  for (const r of roots) walkRouter(r, '', []);
  return out;
}

function buildRoute(
  ctx: ScanContext,
  project: Project,
  r: RouterDef,
  reg: Reg,
  path: string,
  mws: Mw[],
  handlerExpr: Expr | undefined,
): RouteInfo {
  const hits: GuardHit[] = [];
  const unclear: Evidence[] = [];
  for (const mw of mws) {
    const e = mw.expr;
    const baseName = (e.name ?? '').replace(/\(\)$/, '').split('.')[0];
    const imp = baseName ? importOf(ctx, mw.file, baseName) : null;
    if (imp && !imp.target) {
      const lg = libraryGuard(imp.source, imp.imported === 'default' ? baseName : imp.imported);
      if (lg === 'none') continue;
      if (lg === 'unknown') {
        unclear.push({ file: mw.file, line: mw.line, note: `${baseName} from ${imp.source}` });
        continue;
      }
      hits.push({
        kinds: [lg],
        identity: 'verified_token',
        clientHeaders: [],
        names: [baseName],
        certain: true,
        evidence: { file: mw.file, line: mw.line, note: `${baseName} (${imp.source})` },
      });
      continue;
    }
    if (
      !imp &&
      e.k === 'call' &&
      /^(cors|logger|serveStatic|secureHeaders|prettyJSON|etag|compress|timing|cache|csrf)$/.test(baseName)
    )
      continue;
    const f = resolveFnExpr(ctx, mw.file, e, mw.fnId);
    if (!f) {
      if (/auth|guard|admin|session|token|protect|require|gate|access/i.test(e.text))
        unclear.push({ file: mw.file, line: mw.line, note: `middleware ${e.text.slice(0, 40)} not found` });
      continue;
    }
    const g = middlewareGuard(ctx, f, path);
    if (g.hit)
      hits.push({
        ...g.hit,
        evidence: {
          ...g.hit.evidence,
          line: mw.line,
          file: mw.file,
          note: `${g.hit.evidence.note} (registered at line ${mw.line})`,
        },
      });
    else if (g.unclear) unclear.push(g.unclear);
  }
  let handler: FnRef | null = null;
  if (handlerExpr) handler = resolveFnExpr(ctx, r.file, handlerExpr, reg.call.fnId);
  return finishRoute(ctx, project, {
    file: r.file,
    line: reg.call.line,
    method: reg.method,
    path,
    style: r.style,
    handler,
    fallbackRange: { start: reg.call.start, end: reg.call.end },
    hits,
    unclear,
  });
}

export interface RouteDraft {
  file: string;
  line: number;
  method: string;
  path: string;
  style: RouteInfo['style'];
  handler: FnRef | null;
  /** When the handler is a block of statements (raw fetch handlers). */
  stmts?: any[];
  stmtFnId?: number;
  fallbackRange: { start: number; end: number };
  hits: GuardHit[];
  unclear: Evidence[];
  /** Guard already determined by the caller (table-driven routes). */
  forced?: 'none_found' | 'unknown' | null;
}

export const CREDENTIAL_PATH =
  /\/(login|log-in|signin|sign-in|signup|sign-up|register|otp|verify|verify-code|magic|forgot|reset|password|token|refresh|oauth|callback)(\/|$|-)/i;

const INPUT_PATTERNS: Array<[RegExp, (m: RegExpExecArray) => string]> = [
  [/\.req\.param\(\s*['"`]([\w-]+)/, m => 'params.' + m[1]],
  [/\.req\.query\(\s*['"`]([\w-]+)/, m => 'query.' + m[1]],
  [/searchParams\.get\(\s*['"`]([\w-]+)/, m => 'query.' + m[1]],
  [/(?:\.req\.header|headers\.get)\(\s*['"`]([\w-]+)/, m => 'header.' + m[1].toLowerCase()],
  [/\.(?:req\.)?(?:json|parseBody|formData)\(\)/, () => 'body.*'],
];

export function finishRoute(ctx: ScanContext, project: Project, d: RouteDraft): RouteInfo {
  // On login-like routes the handler checks the credentials it was sent: that is the route's job, not a guard in front of it.
  const own = (h: GuardHit[]) =>
    CREDENTIAL_PATH.test(d.path)
      ? h.filter(x => !x.kinds.length || x.kinds.some(k => k === 'rate_limit' || k === 'challenge')).filter(() => false)
      : h;
  const hits = [...d.hits];
  const unclear = [...d.unclear];
  const refs: CodeRef[] = [];
  let range = d.fallbackRange;
  let file = d.file;
  if (d.handler) {
    const h = d.handler;
    file = h.file;
    range = { start: h.fn.start, end: h.fn.end };
    refs.push({ file: h.file, fnId: h.fn.id, start: h.fn.start, end: h.fn.end, line: h.fn.line });
    const stmts = bodyStatements(h.fn.node as any);
    const g = scanStatements(ctx, h.file, stmts, h.fn.id, { mode: 'handler', routePath: d.path });
    hits.push(...own(g.hits));
    unclear.push(...g.unclear);
    // handler that only delegates: return other(c)
    if (!g.hits.length && stmts.length <= 2) {
      const last = unwrap(stmts[stmts.length - 1]);
      const arg =
        last?.type === 'ReturnStatement'
          ? unwrap(last.argument)
          : last?.type === 'ExpressionStatement'
            ? unwrap(last.expression)
            : null;
      const callNode = arg?.type === 'AwaitExpression' ? unwrap(arg.argument) : arg;
      if (callNode?.type === 'CallExpression' && callNode.callee.type === 'Identifier') {
        const f = resolveFnByName(ctx, h.file, callNode.callee.name, h.fn.id);
        if (f) {
          const g2 = scanStatements(ctx, f.file, bodyStatements(f.fn.node as any), f.fn.id, {
            mode: 'handler',
            routePath: d.path,
          });
          hits.push(...own(g2.hits));
          unclear.push(...g2.unclear);
        }
      }
    }
  } else if (d.stmts) {
    const g = scanStatements(ctx, d.file, d.stmts, d.stmtFnId ?? 0, { mode: 'handler', routePath: d.path });
    hits.push(...own(g.hits));
    unclear.push(...g.unclear);
    // a branch that delegates to one function: guards inside it count
    if (!g.hits.length) {
      const m = ctx.model(d.file);
      const direct = m ? callsIn(m, range.start, range.end).filter(c => c.fnId === (d.stmtFnId ?? 0)) : [];
      for (const c of direct.slice(0, 4)) {
        const nm = c.callee.replace(/\(\)$/, '');
        if (!/^[A-Za-z_$][\w$]*$/.test(nm)) continue;
        const f = resolveFnByName(ctx, d.file, nm, c.fnId);
        if (!f || !(f.fn.node as any)?.body) continue;
        const g2 = scanStatements(ctx, f.file, bodyStatements(f.fn.node as any), f.fn.id, {
          mode: 'handler',
          routePath: d.path,
        });
        if (g2.hits.length || g2.unclear.length) {
          hits.push(...own(g2.hits));
          unclear.push(...g2.unclear);
          break;
        }
      }
    }
  }
  const effects = d.handler
    ? fnEffects(ctx, d.handler, 0, new Set(), refs)
    : effectsIn(ctx, d.file, range.start, range.end, 0, new Set(), refs);
  if (!d.handler) refs.unshift({ file: d.file, fnId: null, start: range.start, end: range.end, line: d.line });
  const effectEvidence: Record<string, { file: string; line: number }> = {};
  for (const e of effects) if (!effectEvidence[e.effect]) effectEvidence[e.effect] = { file: e.file, line: e.line };
  if (/\/(admin|superadmin|super-admin|root|internal|ops|backoffice|staff\/manage|manage)(\/|$)/i.test(d.path))
    effectEvidence['admin_op'] = { file: d.file, line: d.line };
  const t = ctx.text(file) ?? '';
  const body = t.slice(range.start, Math.min(range.end, range.start + 20000));
  const inputs = new Set<string>();
  for (const [re, f] of INPUT_PATTERNS) {
    const g = new RegExp(re.source, 'g');
    let m: RegExpExecArray | null;
    while ((m = g.exec(body))) inputs.add(f(m));
  }
  for (const pm of d.path.matchAll(/:(\w+)/g)) inputs.add('params.' + pm[1]);
  let guard = combine(hits, unclear);
  if (d.forced && !hits.length) guard = { ...guard, status: d.forced };
  return {
    project: project.root,
    file: d.file,
    line: d.line,
    method: d.method,
    path: d.path,
    style: d.style,
    handler: d.handler
      ? {
          file: d.handler.file,
          fnId: d.handler.fn.id,
          start: d.handler.fn.start,
          end: d.handler.fn.end,
          line: d.handler.fn.line,
        }
      : { file: d.file, fnId: null, start: range.start, end: range.end, line: d.line },
    guard,
    effects: Object.keys(effectEvidence).sort(),
    effectEvidence,
    inputs: [...inputs].sort().slice(0, 20),
    bodyRefs: dedupeRefs(refs),
  };
}

function dedupeRefs(refs: CodeRef[]): CodeRef[] {
  const seen = new Set<string>();
  const out: CodeRef[] = [];
  for (const r of refs) {
    const k = `${r.file}:${r.start}:${r.end}`;
    if (!seen.has(k)) {
      seen.add(k);
      out.push(r);
    }
  }
  return out.slice(0, 40);
}
