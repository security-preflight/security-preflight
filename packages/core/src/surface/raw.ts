// Raw fetch handlers: if chains, switch statements, startsWith prefixes, nested dispatch functions,
// route tables and Pages Functions.
import type { ScanContext } from '../context';
import type { Project } from '../project/detect';
import { dirOf, under } from '../project/detect';
import type { Evidence } from '../schema/types';
import { dotted, unwrap, walk, isFnNode } from '../code/parse';
import { fnOf, resolveFnByName, resolveFnExpr, resolveExport, type FnRef } from './resolve';
import { bodyStatements, scanStatements, middlewareGuard, guardKinds, identityOf, type GuardHit } from './guards';
import { finishRoute, joinRoute, type RouteDraft } from './routers';
import type { RouteInfo } from './types';

type N = any;

interface DCtx {
  file: string;
  fnId: number;
  req: Set<string>;
  url: Set<string>;
  path: Map<string, string>;
  method: Set<string>;
  combo: Set<string>;
  match: Map<string, { p: string; kind: 'exact' | 'prefix' }>;
  prefix: string;
  exact: boolean;
  methods: string[] | null;
  hits: GuardHit[];
  unclear: Evidence[];
  depth: number;
  visited: Set<string>;
  routerDelegation: boolean;
}

interface Alt {
  path?: { p: string; kind: 'exact' | 'prefix' };
  methods?: string[];
}
interface Cond {
  alts: Alt[];
  neg: boolean;
  other: boolean;
  any: boolean;
}

const HTTP = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$/;

function clone(c: DCtx, over: Partial<DCtx> = {}): DCtx {
  return {
    ...c,
    req: new Set(c.req),
    url: new Set(c.url),
    path: new Map(c.path),
    method: new Set(c.method),
    combo: new Set(c.combo),
    match: new Map(c.match),
    hits: [...c.hits],
    unclear: [...c.unclear],
    ...over,
  };
}

function pathRel(n: N, c: DCtx): string | null {
  n = unwrap(n);
  if (!n) return null;
  if (n.type === 'Identifier') return c.path.has(n.name) ? c.path.get(n.name)! : null;
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    const d = dotted(n);
    if (c.path.has(d)) return c.path.get(d)!;
    if (!n.computed && n.property.name === 'pathname') {
      const o = unwrap(n.object);
      if (o.type === 'Identifier' && c.url.has(o.name)) return '';
      if (o.type === 'NewExpression' && dotted(o.callee) === 'URL') return '';
      if (c.url.has(dotted(o))) return '';
    }
    return null;
  }
  if (
    (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
    (n.callee.type === 'MemberExpression' || n.callee.type === 'OptionalMemberExpression')
  ) {
    const m = n.callee.property?.name;
    if (['toLowerCase', 'trim', 'replace', 'replaceAll', 'normalize'].includes(m)) {
      // path.replace(/\/+$/, '') keeps the meaning
      if (m.startsWith('replace') && n.arguments[0]?.type === 'StringLiteral' && n.arguments[0].value.startsWith('/'))
        return null;
      return pathRel(n.callee.object, c);
    }
  }
  return null;
}

function slicedPath(n: N, c: DCtx): string | null {
  n = unwrap(n);
  if (
    n?.type === 'CallExpression' &&
    n.callee.type === 'MemberExpression' &&
    ['slice', 'substring', 'substr', 'replace'].includes(n.callee.property?.name)
  ) {
    const base = pathRel(n.callee.object, c);
    if (base === null) return null;
    const a0 = n.arguments[0];
    if (n.callee.property.name === 'replace' && a0?.type === 'StringLiteral') return base + a0.value;
    if (a0?.type === 'MemberExpression' && a0.property?.name === 'length' && a0.object.type === 'StringLiteral')
      return base + a0.object.value;
    return c.exact ? null : base + (c.prefix && !base ? c.prefix : '');
  }
  return null;
}

function isMethodRef(n: N, c: DCtx): boolean {
  n = unwrap(n);
  if (!n) return false;
  if (n.type === 'Identifier') return c.method.has(n.name);
  if (n.type === 'MemberExpression' && !n.computed && n.property.name === 'method') {
    const o = dotted(n.object);
    return c.req.has(o) || /^(request|req|rq|r)$/.test(o) || o.endsWith('.request');
  }
  if (
    n.type === 'CallExpression' &&
    n.callee.type === 'MemberExpression' &&
    /^(toUpperCase|toLowerCase)$/.test(n.callee.property?.name)
  )
    return isMethodRef(n.callee.object, c);
  return false;
}

function lit(n: N): string | null {
  n = unwrap(n);
  if (n?.type === 'StringLiteral') return n.value;
  if (n?.type === 'TemplateLiteral' && n.expressions.length === 0) return n.quasis[0].value.cooked;
  return null;
}

export function regexToPath(src: string): { p: string; kind: 'exact' | 'prefix' } | null {
  let s = src;
  const anchoredStart = s.startsWith('^');
  if (anchoredStart) s = s.slice(1);
  if (!anchoredStart) return null;
  const anchoredEnd = /\$$/.test(s);
  if (anchoredEnd) s = s.slice(0, -1);
  s = s.replace(/\(\?:\/\)\?$|\/\?$/, '');
  let out = '';
  let i = 0;
  let param = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '\\' && i + 1 < s.length) {
      const nx = s[i + 1];
      if ('/.-_'.includes(nx)) {
        out += nx;
        i += 2;
        continue;
      }
      if (nx === 'd' || nx === 'w') {
        out += ':p' + ++param;
        i += 2;
        while (s[i] === '+' || s[i] === '*') i++;
        continue;
      }
      return { p: out, kind: 'prefix' };
    }
    if (ch === '(' || ch === '[') {
      // capture group or class -> one parameter segment
      let depth = 0;
      let j = i;
      for (; j < s.length; j++) {
        if (s[j] === '\\') {
          j++;
          continue;
        }
        if (s[j] === '(' || s[j] === '[') depth++;
        if (s[j] === ')' || s[j] === ']') {
          depth--;
          if (depth === 0) break;
        }
      }
      const inner = s.slice(i, j + 1);
      i = j + 1;
      while (s[i] === '+' || s[i] === '*' || s[i] === '?' || s[i] === '{') {
        if (s[i] === '{') {
          while (i < s.length && s[i] !== '}') i++;
        }
        i++;
      }
      if (/^\((?:[a-z0-9_-]+\|)+[a-z0-9_-]+\)$/i.test(inner)) {
        out += inner.slice(1, -1).split('|')[0];
        continue;
      }
      out += ':p' + ++param;
      continue;
    }
    if (ch === '.' && (s[i + 1] === '*' || s[i + 1] === '+')) {
      return { p: out + '*', kind: 'prefix' };
    }
    if (/[?*+|{}^$]/.test(ch)) return { p: out, kind: 'prefix' };
    out += ch;
    i++;
  }
  return { p: out, kind: anchoredEnd ? 'exact' : 'prefix' };
}

function parseCond(n: N, c: DCtx): Cond {
  n = unwrap(n);
  const none: Cond = { alts: [{}], neg: false, other: true, any: false };
  if (!n) return none;
  if (n.type === 'Identifier' && c.match.has(n.name))
    return { alts: [{ path: c.match.get(n.name)! }], neg: false, other: false, any: true };
  if (n.type === 'UnaryExpression' && n.operator === '!') {
    const inner = parseCond(n.argument, c);
    return { ...inner, neg: !inner.neg };
  }
  if (n.type === 'LogicalExpression') {
    const L = parseCond(n.left, c);
    const R = parseCond(n.right, c);
    if (n.operator === '||') {
      if (L.neg || R.neg) return { alts: [{}], neg: false, other: true, any: L.any || R.any };
      return {
        alts: [...(L.any ? L.alts : []), ...(R.any ? R.alts : [])].length
          ? [...(L.any ? L.alts : [{}]), ...(R.any ? R.alts : [{}])]
          : [{}],
        neg: false,
        other: L.other || R.other,
        any: L.any || R.any,
      };
    }
    if (n.operator === '&&') {
      if (L.neg || R.neg)
        return {
          alts: [{}],
          neg: false,
          other: true,
          any: (L.any && !L.neg) || (R.any && !R.neg) ? true : L.any || R.any,
        };
      const alts: Alt[] = [];
      for (const a of L.alts)
        for (const b of R.alts) alts.push({ path: a.path ?? b.path, methods: a.methods ?? b.methods });
      return { alts, neg: false, other: L.other || R.other, any: L.any || R.any };
    }
    return none;
  }
  if (n.type === 'BinaryExpression' && ['===', '==', '!==', '!='].includes(n.operator)) {
    const neg = n.operator.startsWith('!');
    for (const [a, b] of [
      [n.left, n.right],
      [n.right, n.left],
    ]) {
      const v = lit(b);
      if (v === null) continue;
      const rp = pathRel(a, c);
      if (rp !== null)
        return { alts: [{ path: { p: joinRoute(rp, v), kind: 'exact' } }], neg, other: false, any: true };
      if (isMethodRef(a, c) && HTTP.test(v.toUpperCase()))
        return { alts: [{ methods: [v.toUpperCase()] }], neg, other: false, any: true };
      const ua = unwrap(a);
      if (ua.type === 'Identifier' && c.combo.has(ua.name)) {
        const m = /^([A-Z]+)\s+(\/\S*)$/.exec(v);
        if (m) return { alts: [{ methods: [m[1]], path: { p: m[2], kind: 'exact' } }], neg, other: false, any: true };
      }
    }
    return none;
  }
  if (
    (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
    (n.callee.type === 'MemberExpression' || n.callee.type === 'OptionalMemberExpression')
  ) {
    const m = n.callee.property?.name;
    const obj = n.callee.object;
    if (m === 'startsWith') {
      const rp = pathRel(obj, c);
      const v = lit(n.arguments[0]);
      if (rp !== null && v !== null)
        return { alts: [{ path: { p: joinRoute(rp, v), kind: 'prefix' } }], neg: false, other: false, any: true };
    }
    if (m === 'test' && unwrap(obj).type === 'RegExpLiteral') {
      const rp = pathRel(n.arguments[0], c);
      if (rp !== null) {
        const r = regexToPath(unwrap(obj).pattern);
        if (r)
          return { alts: [{ path: { p: joinRoute(rp, r.p), kind: r.kind } }], neg: false, other: false, any: true };
        return { alts: [{ path: { p: rp || '/', kind: 'prefix' } }], neg: false, other: false, any: true };
      }
    }
    if (m === 'match' && unwrap(n.arguments[0])?.type === 'RegExpLiteral') {
      const rp = pathRel(obj, c);
      if (rp !== null) {
        const r = regexToPath(unwrap(n.arguments[0]).pattern);
        if (r)
          return { alts: [{ path: { p: joinRoute(rp, r.p), kind: r.kind } }], neg: false, other: false, any: true };
      }
    }
    if (m === 'includes' && unwrap(obj).type === 'ArrayExpression') {
      const vals = unwrap(obj)
        .elements.map(lit)
        .filter((x: any) => x !== null) as string[];
      const rp = pathRel(n.arguments[0], c);
      if (rp !== null && vals.length)
        return {
          alts: vals.map(v => ({ path: { p: joinRoute(rp, v), kind: 'exact' as const } })),
          neg: false,
          other: false,
          any: true,
        };
      if (isMethodRef(n.arguments[0], c))
        return { alts: [{ methods: vals.map(v => v.toUpperCase()) }], neg: false, other: false, any: true };
    }
    if (m === 'endsWith' || m === 'includes') {
      if (pathRel(obj, c) !== null) return { alts: [{}], neg: false, other: true, any: true };
    }
  }
  return none;
}

function exits(stmt: N): boolean {
  stmt = unwrap(stmt);
  if (!stmt) return false;
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return true;
  if (stmt.type === 'BlockStatement') {
    const l = stmt.body[stmt.body.length - 1];
    return !!l && exits(l);
  }
  if (stmt.type === 'IfStatement') return exits(stmt.consequent) && !!stmt.alternate && exits(stmt.alternate);
  return false;
}

function flat(node: N): N[] {
  node = unwrap(node);
  if (!node) return [];
  if (node.type === 'BlockStatement') return node.body;
  return [node];
}

const dispatcherMemo = new WeakMap<object, Map<string, boolean>>();
function isDispatcherFn(ctx: ScanContext, f: FnRef, pathParams: string[] = []): boolean {
  let memo = dispatcherMemo.get(f.model);
  if (!memo) {
    memo = new Map();
    dispatcherMemo.set(f.model, memo);
  }
  const k = f.fn.id + ':' + pathParams.join(',');
  if (memo.has(k)) return memo.get(k)!;
  const t = (ctx.text(f.file) ?? '').slice(f.fn.start, Math.min(f.fn.end, f.fn.start + 400_000));
  let r =
    /(===|==|!==)\s*['"`]\/|['"`]\/[^'"`\s]*['"`]\s*(===|==|!==)|startsWith\(\s*['"`]\/|case\s+['"`](\/|(GET|POST|PUT|DELETE|PATCH)\s+\/)|\/\^\\\/[^/]*\/\.test\(|\.match\(\s*\/\^\\\//.test(
      t,
    );
  // a parameter that holds (part of) the path compared with literals: sub === 'users', switch (sub)
  for (const p of pathParams) {
    if (r) break;
    const e = p.replace(/[.$]/g, '\\$&');
    if (
      new RegExp(
        `\\b${e}\\s*(===|==|!==)\\s*['"\`]|['"\`]\\s*(===|==)\\s*${e}\\b|\\b${e}\\.startsWith\\(|switch\\s*\\(\\s*${e}\\s*\\)`,
      ).test(t)
    )
      r = true;
  }
  memo.set(k, r);
  return r;
}

function learnDecl(d: N, c: DCtx): void {
  const init = unwrap(d.init);
  if (!init) return;
  const id = d.id;
  if (id.type === 'Identifier') {
    const nm = id.name;
    if (init.type === 'NewExpression' && dotted(init.callee) === 'URL') {
      const a0 = unwrap(init.arguments[0]);
      if (a0?.type === 'MemberExpression' && a0.property?.name === 'url') {
        c.url.add(nm);
        c.req.add(dotted(a0.object));
      }
      return;
    }
    const rp = pathRel(init, c);
    if (rp !== null) {
      c.path.set(nm, rp);
      return;
    }
    const sp = slicedPath(init, c);
    if (sp !== null) {
      c.path.set(nm, sp);
      return;
    }
    if (isMethodRef(init, c)) {
      c.method.add(nm);
      return;
    }
    const mr = matchOf(init, c);
    if (mr) {
      c.match.set(nm, mr);
      return;
    }
    if (
      init.type === 'TemplateLiteral' &&
      init.expressions.length === 2 &&
      isMethodRef(init.expressions[0], c) &&
      pathRel(init.expressions[1], c) !== null
    ) {
      c.combo.add(nm);
      return;
    }
    if (
      init.type === 'BinaryExpression' &&
      init.operator === '+' &&
      /method/.test(dotted(init.left?.left ?? init.left))
    ) {
      c.combo.add(nm);
      return;
    }
  } else if (id.type === 'ObjectPattern') {
    const isUrl =
      (init.type === 'NewExpression' && dotted(init.callee) === 'URL') ||
      (init.type === 'Identifier' && c.url.has(init.name));
    const isReq = init.type === 'Identifier' && c.req.has(init.name);
    for (const p of id.properties) {
      if (p.type !== 'ObjectProperty') continue;
      const key = p.key?.name ?? p.key?.value;
      const local = p.value?.type === 'Identifier' ? p.value.name : p.value?.left?.name;
      if (!local) continue;
      if (isUrl && key === 'pathname') c.path.set(local, '');
      if (isReq && key === 'method') c.method.add(local);
      if (isReq && key === 'url') {
        /* string url */
      }
    }
    if (init.type === 'NewExpression' && dotted(init.callee) === 'URL') {
      const a0 = unwrap(init.arguments[0]);
      if (a0?.type === 'MemberExpression') c.req.add(dotted(a0.object));
    }
  }
}

function hasDispatch(ctx: ScanContext, nodes: N[], c: DCtx): boolean {
  let found = false;
  for (const node of nodes) {
    walk(node, n => {
      if (found) return false;
      if (isFnNode(n)) return false;
      if (n.type === 'IfStatement') {
        const pc = parseCond(n.test, c);
        if (pc.any && pc.alts.some(a => a.path)) {
          found = true;
          return false;
        }
      }
      if (
        n.type === 'SwitchStatement' &&
        (pathRel(n.discriminant, c) !== null ||
          (unwrap(n.discriminant).type === 'Identifier' && c.combo.has(unwrap(n.discriminant).name)))
      ) {
        found = true;
        return false;
      }
      if (n.type === 'VariableDeclarator') {
        learnDecl(n, c);
      }
      if (n.type === 'CallExpression' && delegationTarget(ctx, n, c)) {
        found = true;
        return false;
      }
    });
    if (found) break;
  }
  return found;
}

interface Deleg {
  f: FnRef;
  map: Partial<DCtx> & { path: Map<string, string>; req: Set<string>; url: Set<string>; method: Set<string> };
}

function delegationTarget(ctx: ScanContext, call: N, c: DCtx): Deleg | null {
  if (call.callee.type !== 'Identifier') return null;
  const args = call.arguments.map(unwrap);
  const touches = args.some(
    (a: N) =>
      a &&
      ((a.type === 'Identifier' && (c.req.has(a.name) || c.url.has(a.name) || c.path.has(a.name))) ||
        pathRel(a, c) !== null ||
        slicedPath(a, c) !== null ||
        a.type === 'ObjectExpression'),
  );
  if (!touches) return null;
  const f = resolveFnByName(ctx, c.file, call.callee.name, c.fnId);
  if (!f || !(f.fn.node as N)?.body) return null;
  const map = {
    path: new Map<string, string>(),
    req: new Set<string>(),
    url: new Set<string>(),
    method: new Set<string>(),
  };
  const node = f.fn.node as N;
  args.forEach((a: N, i: number) => {
    const p = node.params[i];
    if (!a || !p) return;
    const pname = p.type === 'Identifier' ? p.name : p.type === 'AssignmentPattern' ? p.left?.name : null;
    if (a.type === 'Identifier') {
      if (pname && c.req.has(a.name)) map.req.add(pname);
      if (pname && c.url.has(a.name)) map.url.add(pname);
      if (pname && c.path.has(a.name)) map.path.set(pname, c.path.get(a.name)!);
      if (pname && c.method.has(a.name)) map.method.add(pname);
    } else if (pname) {
      const rp = pathRel(a, c);
      if (rp !== null) map.path.set(pname, rp);
      const sp = slicedPath(a, c);
      if (sp !== null) map.path.set(pname, sp);
      if (a.type === 'ObjectExpression') {
        for (const pr of a.properties) {
          if (pr.type !== 'ObjectProperty' && pr.type !== 'ObjectMethod') continue;
          const key = pr.key?.name ?? pr.key?.value;
          const v = unwrap(pr.value);
          if (!key || !v) continue;
          if (v.type === 'Identifier' && c.req.has(v.name)) map.req.add(`${pname}.${key}`);
          if (v.type === 'Identifier' && c.url.has(v.name)) map.url.add(`${pname}.${key}`);
          if (v.type === 'Identifier' && c.path.has(v.name)) map.path.set(`${pname}.${key}`, c.path.get(v.name)!);
        }
      }
    }
    if (p.type === 'ObjectPattern' && a.type === 'ObjectExpression') {
      for (const pr of p.properties) {
        const key = pr.key?.name;
        const local = pr.value?.name;
        if (!key || !local) continue;
        const src = a.properties.find((q: N) => (q.key?.name ?? q.key?.value) === key);
        const v = unwrap(src?.value);
        if (v?.type === 'Identifier') {
          if (c.req.has(v.name)) map.req.add(local);
          if (c.url.has(v.name)) map.url.add(local);
          if (c.path.has(v.name)) map.path.set(local, c.path.get(v.name)!);
        }
      }
    }
  });
  if (!map.path.size && !map.req.size && !map.url.size) return null;
  if (!isDispatcherFn(ctx, f, [...map.path.keys()])) return null;
  return { f, map };
}

export class RawExtractor {
  routes: RouteInfo[] = [];
  constructor(
    private ctx: ScanContext,
    private project: Project,
  ) {}

  private emit(c: DCtx, stmts: N[], range: { start: number; end: number }, line: number) {
    const path = c.prefix ? (c.exact ? c.prefix : c.prefix.endsWith('*') ? c.prefix : joinRoute(c.prefix, '*')) : '/*';
    const draft: RouteDraft = {
      file: c.file,
      line,
      method: (c.methods ?? ['ANY']).join(','),
      path,
      style: 'raw',
      handler: null,
      stmts,
      stmtFnId: c.fnId,
      fallbackRange: range,
      hits: c.hits,
      unclear: c.unclear,
    };
    this.routes.push(finishRoute(this.ctx, this.project, draft));
  }

  private region(node: N, c: DCtx, line: number) {
    const stmts = flat(node);
    const probe = clone(c);
    if (c.depth < 8 && hasDispatch(this.ctx, stmts, probe)) {
      this.stmts(stmts, c);
      return;
    }
    if (!stmts.length) return;
    // a bare `return preflight()` for OPTIONS etc. still is a route; keep it
    this.emit(c, stmts, { start: unwrap(node).start, end: unwrap(node).end }, line);
  }

  stmts(list: N[], c: DCtx): void {
    if (c.depth > 10) return;
    for (let i = 0; i < list.length; i++) {
      const s = unwrap(list[i]);
      if (!s) continue;
      const line = this.ctx.lineAt(c.file, s.start);
      switch (s.type) {
        case 'VariableDeclaration':
          for (const d of s.declarations) learnDecl(d, c);
          this.delegations(s, c);
          break;
        case 'ExpressionStatement':
        case 'ReturnStatement':
          if (s.type === 'ExpressionStatement' && unwrap(s.expression)?.type === 'AssignmentExpression') {
            const a = unwrap(s.expression);
            if (a.left.type === 'Identifier') learnDecl({ id: a.left, init: a.right }, c);
          }
          this.delegations(s, c);
          break;
        case 'BlockStatement':
          this.stmts(s.body, c);
          break;
        case 'TryStatement':
          this.stmts(s.block.body, c);
          break;
        case 'IfStatement':
          this.ifStmt(s, c, line);
          break;
        case 'SwitchStatement':
          this.switchStmt(s, c);
          break;
        case 'ForOfStatement':
          this.tableLoop(s, c);
          break;
        default:
          break;
      }
    }
  }

  private ifStmt(s: N, c: DCtx, line: number) {
    const pc = parseCond(s.test, c);
    const hasPath = pc.any && pc.alts.some(a => a.path);
    const hasMethod = pc.any && pc.alts.some(a => a.methods);
    if (pc.any && (hasPath || hasMethod)) {
      if (pc.neg) {
        if (exits(s.consequent) && pc.alts.length === 1) {
          const a = pc.alts[0];
          if (a.path && a.path.kind === 'prefix') {
            c.prefix = a.path.p;
            c.exact = false;
          }
          if (a.methods) c.methods = a.methods;
        } else if (exits(s.consequent) && hasMethod && !hasPath) {
          c.methods = [...new Set(pc.alts.flatMap(a => a.methods ?? []))];
        }
        if (s.alternate) this.region(s.alternate, c, line);
        return;
      }
      if (!hasPath && hasMethod) {
        const methods = [...new Set(pc.alts.flatMap(a => a.methods ?? []))];
        const cc = clone(c, { methods, depth: c.depth + 1 });
        const cons = flat(s.consequent);
        if (hasDispatch(this.ctx, cons, clone(cc))) this.stmts(cons, cc);
        else if (!(methods.length === 1 && methods[0] === 'OPTIONS') && c.prefix) this.region(s.consequent, cc, line);
      } else {
        const a = pc.alts.find(x => x.path) ?? pc.alts[0];
        const cc = clone(c, { depth: c.depth + 1 });
        if (a.path) {
          cc.prefix = a.path.p;
          cc.exact = a.path.kind === 'exact';
        }
        if (a.methods) cc.methods = a.methods;
        // a check folded into the route test: if (p === '/admin/stats' && req.headers.get('x-admin') === env.ADMIN_TOKEN)
        if (pc.other) {
          const tt = (this.ctx.text(c.file) ?? '').slice(s.test.start, s.test.end);
          const kinds = guardKinds(tt).filter(k => k !== 'rate_limit' && k !== 'challenge');
          if (kinds.length && /&&/.test(tt)) {
            const id = identityOf(tt, kinds);
            cc.hits.push({
              kinds,
              identity: id.source,
              clientHeaders: id.headers,
              names: [],
              certain: true,
              evidence: {
                file: c.file,
                line,
                note: 'check in the route condition: ' + tt.replace(/\s+/g, ' ').slice(0, 80),
              },
            });
          }
        }
        this.region(s.consequent, cc, line);
      }
      if (s.alternate) {
        const alt = unwrap(s.alternate);
        if (alt.type === 'IfStatement') this.ifStmt(alt, c, this.ctx.lineAt(c.file, alt.start));
        else this.stmts(flat(alt), c);
      }
      return;
    }
    // not a dispatch test: a guard?
    if (exits(s.consequent)) {
      const g = scanStatements(this.ctx, c.file, [s], c.fnId, { mode: 'handler' });
      if (g.hits.length) {
        c.hits.push(...g.hits);
        return;
      }
      if (g.unclear.length) c.unclear.push(...g.unclear);
    }
    const cons = flat(s.consequent);
    if (hasDispatch(this.ctx, cons, clone(c))) this.stmts(cons, clone(c, { depth: c.depth + 1 }));
    if (s.alternate) {
      const alt = flat(s.alternate);
      if (hasDispatch(this.ctx, alt, clone(c))) this.stmts(alt, clone(c, { depth: c.depth + 1 }));
    }
  }

  private switchStmt(s: N, c: DCtx) {
    const disc = unwrap(s.discriminant);
    const rp = pathRel(disc, c);
    const isMethod = isMethodRef(disc, c);
    const isCombo = disc.type === 'Identifier' && c.combo.has(disc.name);
    const isTrue = disc.type === 'BooleanLiteral' && disc.value === true;
    if (rp === null && !isMethod && !isCombo && !isTrue) {
      for (const cs of s.cases)
        if (hasDispatch(this.ctx, cs.consequent, clone(c))) this.stmts(cs.consequent, clone(c, { depth: c.depth + 1 }));
      return;
    }
    let pending: N[] = [];
    for (const cs of s.cases) {
      if (cs.test) pending.push(cs.test);
      if (!cs.consequent.length) continue;
      const tests = pending;
      pending = [];
      const cc = clone(c, { depth: c.depth + 1 });
      const first = tests[0];
      if (!first) {
        continue;
      }
      if (isTrue) {
        const pc = parseCond(first, c);
        const a = pc.alts.find(x => x.path) ?? pc.alts[0];
        if (!pc.any || pc.neg) continue;
        if (a.path) {
          cc.prefix = a.path.p;
          cc.exact = a.path.kind === 'exact';
        }
        if (a.methods) cc.methods = a.methods;
      } else {
        const v = lit(first);
        if (v === null) continue;
        if (rp !== null) {
          cc.prefix = joinRoute(rp, v);
          cc.exact = true;
        } else if (isMethod)
          cc.methods = tests
            .map(lit)
            .filter(Boolean)
            .map((x: any) => x.toUpperCase());
        else if (isCombo) {
          const m = /^([A-Z]+)\s+(\/\S*)$/.exec(v);
          if (!m) continue;
          cc.methods = [m[1]];
          cc.prefix = m[2];
          cc.exact = true;
        }
      }
      const node = { type: 'BlockStatement', body: cs.consequent, start: cs.start, end: cs.end };
      this.region(node, cc, this.ctx.lineAt(c.file, cs.start));
    }
  }

  private delegations(s: N, c: DCtx) {
    walk(s, n => {
      if (isFnNode(n) && !(n.type === 'ArrowFunctionExpression' && n.params.length === 0)) return false;
      if (n.type !== 'CallExpression') return;
      const callee = dotted(n.callee);
      if (
        /\.(fetch|handle)$/.test(callee) &&
        !/^(env\.|c\.env|this\.)/.test(callee) &&
        callee !== 'fetch' &&
        n.arguments.some((a: N) => unwrap(a)?.type === 'Identifier' && c.req.has(unwrap(a).name))
      ) {
        c.routerDelegation = true;
        return false;
      }
      const d = delegationTarget(this.ctx, n, c);
      if (!d) return;
      const key = d.f.file + '#' + d.f.fn.id;
      if (c.visited.has(key)) return false;
      const cc: DCtx = {
        ...clone(c),
        file: d.f.file,
        fnId: d.f.fn.id,
        req: d.map.req,
        url: d.map.url,
        path: d.map.path,
        method: d.map.method,
        combo: new Set(),
        match: new Map(),
        depth: c.depth + 1,
        visited: new Set([...c.visited, key]),
      };
      this.stmts(bodyStatements(d.f.fn.node as N), cc);
      return false;
    });
  }

  /** Route tables: const ROUTES = [['GET', '/api/x', true, handler], ...] dispatched in a for-of loop. */
  private tableLoop(s: N, c: DCtx) {
    const right = unwrap(s.right);
    if (right?.type !== 'Identifier') return;
    const model = this.ctx.model(c.file);
    if (!model) return;
    const tableVar = model.vars.find(v => v.name === right.name && v.init?.k === 'arr');
    if (!tableVar?.init?.parts) return;
    const rows = tableVar.init.parts.filter(
      r =>
        r.k === 'arr' &&
        r.parts &&
        r.parts.length >= 3 &&
        r.parts[0].k === 'str' &&
        HTTP.test((r.parts[0].value ?? '').toUpperCase()) &&
        r.parts[1].k === 'str' &&
        (r.parts[1].value ?? '').startsWith('/'),
    );
    if (rows.length < 2) return;
    const left = unwrap(s.left);
    const pattern = left.type === 'VariableDeclaration' ? left.declarations[0].id : left;
    const names: (string | null)[] =
      pattern.type === 'ArrayPattern' ? pattern.elements.map((e: N) => (e?.type === 'Identifier' ? e.name : null)) : [];
    const loopBody = flat(s.body);
    for (const row of rows) {
      const parts = row.parts!;
      const method = (parts[0].value ?? '').toUpperCase();
      const path = parts[1].value ?? '/';
      const hExpr = [...parts].reverse().find(p => p.k === 'fn' || p.k === 'id' || p.k === 'mem');
      const handler = hExpr ? resolveFnExpr(this.ctx, c.file, hExpr, 0) : null;
      // evaluate the loop's guard branches for this row's flag values
      const hits: GuardHit[] = [...c.hits];
      let forced: RouteDraft['forced'] = null;
      const flagIdx = parts.findIndex((p, i) => i >= 2 && (p.k === 'bool' || p.k === 'str' || p.k === 'null'));
      const flagName = flagIdx >= 0 ? names[flagIdx] : null;
      if (flagName) {
        const branch = this.flagBranch(loopBody, flagName, parts[flagIdx]);
        if (branch === undefined) forced = 'unknown';
        else if (branch) {
          const g = scanStatements(this.ctx, c.file, branch, c.fnId, { mode: 'handler' });
          if (g.hits.length) hits.push(...g.hits);
          else {
            // guard delegated: const denied = await authenticate(rc); if (denied) return denied
            forced = 'unknown';
          }
        }
      }
      this.routes.push(
        finishRoute(this.ctx, this.project, {
          file: c.file,
          line: row.line,
          method,
          path,
          style: 'table',
          handler,
          fallbackRange: { start: row.start, end: row.end },
          hits,
          unclear: [...c.unclear],
          forced,
        }),
      );
    }
  }

  /** Statements that run for a flag value; null when no branch applies; undefined when unclear. */
  private flagBranch(body: N[], flag: string, val: { k: string; value?: string }): N[] | null | undefined {
    const truthy = val.k === 'bool' ? val.value === 'true' : val.k === 'str' ? (val.value ?? '') !== '' : false;
    const evalTest = (t: N): boolean | undefined => {
      t = unwrap(t);
      if (t.type === 'Identifier' && t.name === flag) return truthy;
      if (t.type === 'UnaryExpression' && t.operator === '!') {
        const r = evalTest(t.argument);
        return r === undefined ? undefined : !r;
      }
      if (t.type === 'BinaryExpression' && ['===', '==', '!==', '!='].includes(t.operator)) {
        const l = unwrap(t.left),
          r = unwrap(t.right);
        const other =
          l.type === 'Identifier' && l.name === flag ? r : r.type === 'Identifier' && r.name === flag ? l : null;
        if (!other) return undefined;
        const lv =
          other.type === 'StringLiteral'
            ? other.value
            : other.type === 'BooleanLiteral'
              ? String(other.value)
              : undefined;
        if (lv === undefined) return undefined;
        const eq = (val.value ?? '') === lv;
        return t.operator.startsWith('!') ? !eq : eq;
      }
      return undefined;
    };
    let found = false;
    for (const s0 of body) {
      const s = unwrap(s0);
      if (s.type !== 'IfStatement') continue;
      let cur: N = s;
      while (cur && cur.type === 'IfStatement') {
        const refs = JSON.stringify(cur.test, ['type', 'name', 'left', 'right', 'argument']).includes(
          `"name":"${flag}"`,
        );
        if (!refs) break;
        found = true;
        const r = evalTest(cur.test);
        if (r === undefined) return undefined;
        if (r) return flat(cur.consequent);
        cur = cur.alternate ? unwrap(cur.alternate) : null;
        if (cur && cur.type !== 'IfStatement') return flat(cur);
      }
      if (found) return null;
    }
    return found ? null : null;
  }
}

/** Find fetch handlers: export default { fetch }, addEventListener('fetch'), WorkerEntrypoint.fetch. */
export function fetchHandlers(ctx: ScanContext, project: Project): FnRef[] {
  const out: FnRef[] = [];
  for (const file of project.entries) {
    const m = ctx.model(file);
    if (!m?.parsed) continue;
    const ast = m.ast as N;
    for (const st of ast.program.body) {
      if (st.type === 'ExportDefaultDeclaration') {
        let d = unwrap(st.declaration);
        if (d.type === 'Identifier') {
          const v = m.vars.find(x => x.name === d.name && x.fnId === 0 && x.init?.k === 'obj');
          if (v) {
            walk(ast.program, n => {
              if (n.type === 'VariableDeclarator' && n.id?.name === d.name) {
                d = unwrap(n.init);
                return false;
              }
            });
          }
        }
        if (d.type === 'ObjectExpression') {
          for (const p of d.properties) {
            const key = p.key?.name ?? p.key?.value;
            if (key !== 'fetch') continue;
            if (p.type === 'ObjectMethod') {
              const fn = m.functions.find(f => f.node === p);
              if (fn) out.push({ file, model: m, fn });
            } else if (p.type === 'ObjectProperty') {
              const v = unwrap(p.value);
              if (v.type === 'FunctionExpression' || v.type === 'ArrowFunctionExpression') {
                const fn = m.functions.find(f => f.node === v);
                if (fn) out.push({ file, model: m, fn });
              } else if (v.type === 'Identifier') {
                const r = resolveFnByName(ctx, file, v.name, 0);
                if (r) out.push(r);
              }
            }
          }
        }
        if (d.type === 'ClassDeclaration' || d.type === 'ClassExpression') {
          for (const el of d.body.body)
            if (el.type === 'ClassMethod' && el.key?.name === 'fetch') {
              const fn = m.functions.find(f => f.node === el);
              if (fn) out.push({ file, model: m, fn });
            }
        }
      }
    }
    for (const call of m.calls) {
      if (call.callee === 'addEventListener' && call.args[0]?.value === 'fetch' && call.args[1]?.k === 'fn') {
        const fn = fnOf(m, call.args[1].fnId);
        if (fn) out.push({ file, model: m, fn });
      }
    }
  }
  return out;
}

export function extractRawRoutes(ctx: ScanContext, project: Project): RouteInfo[] {
  const ex = new RawExtractor(ctx, project);
  for (const h of fetchHandlers(ctx, project)) {
    const node = h.fn.node as N;
    const reqName = node.params[0]?.type === 'Identifier' ? node.params[0].name : 'request';
    const c: DCtx = {
      file: h.file,
      fnId: h.fn.id,
      req: new Set([reqName]),
      url: new Set(),
      path: new Map(),
      method: new Set(),
      combo: new Set(),
      match: new Map(),
      prefix: '',
      exact: false,
      methods: null,
      hits: [],
      unclear: [],
      depth: 0,
      visited: new Set([h.file + '#' + h.fn.id]),
      routerDelegation: false,
    };
    ex.stmts(bodyStatements(node), c);
  }
  return ex.routes;
}

const PAGES_METHOD: Record<string, string> = {
  onRequest: 'ANY',
  onRequestGet: 'GET',
  onRequestPost: 'POST',
  onRequestPut: 'PUT',
  onRequestDelete: 'DELETE',
  onRequestPatch: 'PATCH',
  onRequestHead: 'HEAD',
  onRequestOptions: 'OPTIONS',
};

export function pagesPath(rel: string): string {
  let p = rel.replace(/\.(m?[jt]sx?)$/, '');
  p = p.replace(/(^|\/)index$/, '');
  p = p.replace(/\[\[([^\]]+)\]\]/g, '*').replace(/\[([^\]]+)\]/g, ':$1');
  return '/' + p;
}

export function extractPagesRoutes(ctx: ScanContext, project: Project): RouteInfo[] {
  if (project.kind !== 'pages') return [];
  const fnDir = project.root === '.' ? 'functions' : project.root + '/functions';
  const out: RouteInfo[] = [];
  const files = project.codeFiles.filter(f => under(f, fnDir));
  const middlewares = files.filter(f => /\/_middleware\.[mc]?[jt]sx?$/.test(f));
  for (const file of files) {
    if (/\/_middleware\./.test(file)) continue;
    const m = ctx.model(file);
    if (!m?.parsed) continue;
    const rel = file.slice(fnDir.length + 1);
    const path = pagesPath(rel);
    for (const ex of m.exports) {
      const method = PAGES_METHOD[ex.exported];
      if (!method) continue;
      const handler = resolveExport(ctx, file, ex.exported);
      const hits: GuardHit[] = [];
      const unclear: Evidence[] = [];
      for (const mw of middlewares) {
        if (!under(file, dirOf(mw))) continue;
        const mm = ctx.model(mw);
        const exp = mm?.exports.find(e => e.exported === 'onRequest');
        if (!mm || !exp) continue;
        const fns: FnRef[] = [];
        if (exp.expr?.k === 'arr')
          for (const p of exp.expr.parts ?? []) {
            const r = resolveFnExpr(ctx, mw, p, 0);
            if (r) fns.push(r);
          }
        else {
          const r = resolveExport(ctx, mw, 'onRequest');
          if (r) fns.push(r);
        }
        for (const f of fns) {
          const g = middlewareGuard(ctx, f, path);
          if (g.hit) hits.push(g.hit);
          else if (g.unclear) unclear.push(g.unclear);
        }
      }
      out.push(
        finishRoute(ctx, project, {
          file,
          line: ex.line,
          method,
          path,
          style: 'pages',
          handler,
          fallbackRange: { start: 0, end: 0 },
          hits,
          unclear,
        }),
      );
    }
  }
  return out;
}

/** path.match(/^/x/(d+)$/) or /re/.exec(path): a route pattern held in a variable. */
function matchOf(init: N, c: DCtx): { p: string; kind: 'exact' | 'prefix' } | null {
  if (init?.type !== 'CallExpression' || init.callee.type !== 'MemberExpression') return null;
  const m = init.callee.property?.name;
  let re: N = null;
  let subject: N = null;
  if (m === 'match') {
    re = unwrap(init.arguments[0]);
    subject = init.callee.object;
  } else if (m === 'exec') {
    re = unwrap(init.callee.object);
    subject = init.arguments[0];
  }
  if (re?.type !== 'RegExpLiteral') return null;
  const rp = pathRel(subject, c);
  if (rp === null) return null;
  const r = regexToPath(re.pattern);
  return r ? { p: joinRoute(rp, r.p), kind: r.kind } : null;
}
