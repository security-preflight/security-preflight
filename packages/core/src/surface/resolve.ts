// Resolve names to functions across files.
import type { ScanContext } from '../context';
import type { CallSite, Expr, FileModel, FnInfo, VarInfo } from '../code/model';
import { resolveImport } from '../project/detect';

export interface FnRef {
  file: string;
  model: FileModel;
  fn: FnInfo;
}

const sortedCalls = new WeakMap<FileModel, CallSite[]>();
export function callsIn(model: FileModel, start: number, end: number): CallSite[] {
  let arr = sortedCalls.get(model);
  if (!arr) {
    arr = [...model.calls].sort((a, b) => a.start - b.start);
    sortedCalls.set(model, arr);
  }
  let lo = 0,
    hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid].start < start) lo = mid + 1;
    else hi = mid;
  }
  const out: CallSite[] = [];
  for (let i = lo; i < arr.length && arr[i].start < end; i++) out.push(arr[i]);
  return out;
}

const fnByName = new WeakMap<FileModel, Map<string, FnInfo[]>>();
function fnsNamed(model: FileModel, name: string): FnInfo[] {
  let m = fnByName.get(model);
  if (!m) {
    m = new Map();
    for (const f of model.functions) {
      if (!f.name) continue;
      const a = m.get(f.name) ?? [];
      a.push(f);
      m.set(f.name, a);
    }
    fnByName.set(model, m);
  }
  return m.get(name) ?? [];
}

const varByName = new WeakMap<FileModel, Map<string, VarInfo[]>>();
export function varsNamed(model: FileModel, name: string): VarInfo[] {
  let m = varByName.get(model);
  if (!m) {
    m = new Map();
    for (const v of model.vars) {
      const a = m.get(v.name) ?? [];
      a.push(v);
      m.set(v.name, a);
    }
    varByName.set(model, m);
  }
  return m.get(name) ?? [];
}

/** Ancestor chain of function ids, innermost first, ending with 0 (module). */
export function fnChain(model: FileModel, fnId: number): number[] {
  const out: number[] = [];
  let cur = fnId;
  let guard = 0;
  while (cur && guard++ < 100) {
    out.push(cur);
    cur = model.functions[cur - 1]?.parent ?? 0;
  }
  out.push(0);
  return out;
}

/** Visible definitions of a variable from inside fnId (innermost scope first). */
export function visibleVars(model: FileModel, name: string, fnId: number): VarInfo[] {
  const all = varsNamed(model, name);
  if (!all.length) return all;
  const chain = fnChain(model, fnId);
  for (const s of chain) {
    const here = all.filter(v => v.fnId === s);
    if (here.length) return here;
  }
  return [];
}

export function fnOf(model: FileModel, id: number | undefined | null): FnInfo | null {
  return id ? (model.functions[id - 1] ?? null) : null;
}

export function resolveFnByName(ctx: ScanContext, file: string, name: string, fromFn = 0, depth = 0): FnRef | null {
  const model = ctx.model(file);
  if (!model || depth > 6) return null;
  // local function with that name, prefer visible scopes
  const chain = fnChain(model, fromFn);
  const cands = fnsNamed(model, name);
  if (cands.length) {
    for (const s of chain) {
      const c = cands.find(f => f.parent === s);
      if (c) return { file, model, fn: c };
    }
  }
  // variable alias: const h = something
  const vs = visibleVars(model, name, fromFn).filter(v => v.kind !== 'param');
  for (const v of vs) {
    if (v.init?.k === 'fn' && v.init.fnId) {
      const fn = fnOf(model, v.init.fnId);
      if (fn) return { file, model, fn };
    }
    if (v.init?.k === 'id' && v.init.name && v.init.name !== name) {
      const r = resolveFnByName(ctx, file, v.init.name, fromFn, depth + 1);
      if (r) return r;
    }
    // wrappers such as createMiddleware(async (c, next) => …)
    if (v.init?.k === 'call' && v.init.parts?.length) {
      const fnArg = v.init.parts.find(p => p.k === 'fn');
      if (fnArg?.fnId) {
        const fn = fnOf(model, fnArg.fnId);
        if (fn) return { file, model, fn };
      }
    }
  }
  if (cands.length) return { file, model, fn: cands[0] };
  // import
  for (const imp of model.imports) {
    for (const s of imp.specifiers) {
      if (s.local !== name) continue;
      const target = resolveImport(file, imp.source, ctx.fileSet);
      if (!target) return null;
      return resolveExport(ctx, target, s.imported, depth + 1);
    }
  }
  return null;
}

export function resolveExport(ctx: ScanContext, file: string, exported: string, depth = 0): FnRef | null {
  const model = ctx.model(file);
  if (!model || depth > 6) return null;
  for (const e of model.exports) {
    if (e.exported !== exported) continue;
    if (e.fnId) {
      const fn = fnOf(model, e.fnId);
      if (fn) return { file, model, fn };
    }
    if (e.expr?.k === 'fn' && e.expr.fnId) {
      const fn = fnOf(model, e.expr.fnId);
      if (fn) return { file, model, fn };
    }
    if (e.local && e.local !== exported) return resolveFnByName(ctx, file, e.local, 0, depth + 1);
    if (e.local) {
      const r = resolveFnByName(ctx, file, e.local, 0, depth + 1);
      if (r) return r;
    }
  }
  for (const imp of model.imports) {
    if (imp.kind !== 'reexport') continue;
    for (const s of imp.specifiers) {
      if (s.local === exported || s.imported === '*') {
        const target = resolveImport(file, imp.source, ctx.fileSet);
        if (target) {
          const r = resolveExport(ctx, target, s.imported === '*' ? exported : s.imported, depth + 1);
          if (r) return r;
        }
      }
    }
  }
  return null;
}

/** Module that a local name was imported from, with the imported name. */
export function importOf(
  ctx: ScanContext,
  file: string,
  local: string,
): { target: string | null; source: string; imported: string } | null {
  const model = ctx.model(file);
  if (!model) return null;
  for (const imp of model.imports)
    for (const s of imp.specifiers)
      if (s.local === local)
        return { target: resolveImport(file, imp.source, ctx.fileSet), source: imp.source, imported: s.imported };
  return null;
}

/** Resolve an expression used as a handler or middleware to a function. */
export function resolveFnExpr(ctx: ScanContext, file: string, e: Expr, fromFn = 0, depth = 0): FnRef | null {
  const model = ctx.model(file);
  if (!model || depth > 5) return null;
  if (e.k === 'fn' && e.fnId) {
    const fn = fnOf(model, e.fnId);
    return fn ? { file, model, fn } : null;
  }
  if (e.k === 'id' && e.name) return resolveFnByName(ctx, file, e.name, fromFn, depth);
  if (e.k === 'mem' && e.name) {
    const [ns, ...rest] = e.name.split('.');
    if (rest.length === 1) {
      const imp = importOf(ctx, file, ns);
      if (imp?.imported === '*' && imp.target) return resolveExport(ctx, imp.target, rest[0], depth + 1);
      // object of handlers in the same file: const handlers = { a: fn }
      for (const v of visibleVars(model, ns, fromFn)) {
        if (v.init?.k === 'obj' && v.init.keys) {
          const i = v.init.keys.indexOf(rest[0]);
          if (i >= 0 && v.init.parts) return resolveFnExpr(ctx, file, v.init.parts[i], fromFn, depth + 1);
        }
      }
    }
    return null;
  }
  if (e.k === 'call' && e.name) {
    // factory: requirePermission('x') returns the middleware
    const f = resolveFnByName(ctx, file, e.name.replace(/\(\)$/, ''), fromFn, depth + 1);
    if (!f) return null;
    return factoryResult(ctx, f, depth + 1) ?? f;
  }
  return null;
}

/** If a function returns a function, the returned one. */
export function factoryResult(ctx: ScanContext, f: FnRef, depth = 0): FnRef | null {
  for (const r of f.model.returns) {
    if (r.fnId !== f.fn.id || !r.expr) continue;
    if (r.expr.k === 'fn' && r.expr.fnId) {
      const fn = fnOf(f.model, r.expr.fnId);
      if (fn) return { file: f.file, model: f.model, fn };
    }
    if (r.expr.k === 'id' && r.expr.name) {
      const inner = resolveFnByName(ctx, f.file, r.expr.name, f.fn.id, depth + 1);
      if (inner && inner.fn.id !== f.fn.id) return inner;
    }
  }
  return null;
}
