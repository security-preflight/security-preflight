// SQL built from dynamic values: one analysis shared by INJ001 (traced request input, confirmed) and INJ007
// (untraced values on unguarded routes, experimental: such values are usually SQL fragments built by helpers in other
// files).
import type { ScanContext } from '../../context';
import type { Project } from '../../project/detect';
import type { RouteInfo } from '../../surface/types';
import type { Expr, FileModel } from '../../code/model';
import { serverFiles, lineOf, classify, calleeLast, type Taint } from '../helpers';
import { visibleVars } from '../../surface/resolve';

function sinkCall(callee: string): boolean {
  const c = callee.replace(/\(\)/g, '');
  const segs = c.split('.');
  const last = segs[segs.length - 1];
  const recv = segs[segs.length - 2] ?? '';
  if (last === 'prepare' || last === 'exec')
    return (
      /db|DB|sql|d1|database|env|conn|client|sqlite/i.test(c) &&
      !/^(regex|re|pattern|RegExp)/i.test(recv) &&
      recv !== 'stmt'
    );
  if (/^\$(query|execute)RawUnsafe$/.test(last)) return true;
  if (last === 'unsafe') return /sql/i.test(recv);
  if (last === 'raw') return /^(knex|db|sql|trx)$/i.test(recv);
  if (last === 'query' || last === 'execute') return /^(pool|client|conn|connection|db|pg|mysql|sql)$/i.test(recv);
  return false;
}

/** Dynamic parts of the SQL argument, following a variable built in the same function. */
function dynamicParts(model: FileModel, e: Expr | undefined, fnId: number, depth = 0): Expr[] {
  if (!e || depth > 4) return [];
  if (e.k === 'tpl') return e.parts ?? [];
  if (e.k === 'bin' && e.op === '+')
    return (e.parts ?? []).flatMap(p =>
      p.k === 'str' ? [] : p.k === 'tpl' || p.k === 'bin' ? dynamicParts(model, p, fnId, depth + 1) : [p],
    );
  if (e.k === 'id' && e.name) {
    const out: Expr[] = [];
    for (const v of visibleVars(model, e.name, fnId)) {
      if (!v.init || v.kind === 'param') {
        if (v.kind === 'param') out.push(e);
        continue;
      }
      out.push(...dynamicParts(model, v.init, v.fnId, depth + 1));
    }
    return out;
  }
  if (e.k === 'cond') return (e.parts ?? []).slice(1).flatMap(p => dynamicParts(model, p, fnId, depth + 1));
  if (e.k === 'call' && /\.join$/.test(e.name ?? '')) return [e];
  return [];
}

const NUMBERED_PLACEHOLDERS = /^[\w$.]+\.map\( ?\( ?_?\w* ?, ?(\w+) ?\) ?=> ?`\?\$\{ ?\1 ?\+ ?\d+ ?\}` ?\)\.join\(/;

/** Every visible binding of this name in the function is a parameter (of this function or an enclosing one). */
function isParam(model: FileModel, name: string, fnId: number): boolean {
  const vs = visibleVars(model, name, fnId);
  return vs.length > 0 && vs.every(v => v.kind === 'param');
}

export interface SqlHit {
  file: string;
  line: number;
  evidence: string;
  anchor: string;
  culprit: string;
  tainted: boolean;
  open: RouteInfo[];
}

const memo = new WeakMap<ScanContext, Map<string, SqlHit[]>>();

/** Every SQL sink with a dynamic part: traced request input (tainted), or an untraced value inside a route with no guard. */
export function sqlHits(ctx: ScanContext, p: Project, routes: RouteInfo[]): SqlHit[] {
  let m = memo.get(ctx);
  if (!m) {
    m = new Map();
    memo.set(ctx, m);
  }
  const got = m.get(p.root);
  if (got) return got;
  const out: SqlHit[] = [];
  for (const { file, model } of serverFiles(ctx, p)) {
    for (const c of model.calls) {
      if (!sinkCall(c.callee)) continue;
      const arg = c.args[0];
      if (!arg) continue;
      const parts = dynamicParts(model, arg, c.fnId);
      if (!parts.length) continue;
      let worst: Taint = 'safe';
      let culprit = '';
      const unknownParts: Expr[] = [];
      for (const part of parts) {
        // numbered placeholders: xs.map((_, i) => `?${i + 2}`).join(', ')
        if (NUMBERED_PLACEHOLDERS.test(part.text.replace(/\s+/g, ' '))) continue;
        const t = classify(model, part, c.fnId);
        if (t === 'tainted') {
          worst = 'tainted';
          culprit = part.text;
          break;
        }
        if (t === 'unknown') {
          unknownParts.push(part);
          if (worst === 'safe') {
            worst = 'unknown';
            culprit = part.text;
          }
        }
      }
      if (worst === 'safe') continue;
      // A query helper whose SQL arrives as a parameter (all(db, sql, ...params)) builds nothing itself: the SQL is
      // written by its callers, in other files.
      if (worst === 'unknown' && unknownParts.every(x => x.k === 'id' && isParam(model, x.name ?? '', c.fnId)))
        continue;
      const base = {
        file,
        line: c.line,
        evidence: lineOf(ctx, file, c.line),
        anchor: `${calleeLast(c)}:${culprit.slice(0, 60)}`,
        culprit,
      };
      if (worst === 'tainted') {
        out.push({ ...base, tainted: true, open: [] });
        continue;
      }
      // Untraced values are almost always SQL fragment helpers: reported (INJ007) only inside a route where the extractor
      // saw no guard at all.
      const open = routes.filter(
        r =>
          r.guard.status === 'none_found' &&
          r.bodyRefs.some(b => b.file === file && c.start >= b.start && c.start < b.end),
      );
      if (open.length) out.push({ ...base, tainted: false, open });
    }
  }
  m.set(p.root, out);
  return out;
}
