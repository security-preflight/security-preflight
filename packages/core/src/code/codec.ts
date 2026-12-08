// Compact form of a FileModel for the cache: no syntax tree, and no `text` on expressions or call sites,
// because that text is always source.slice(start, end) capped at TEXT_CAP (see ExprBuilder.text).
import type { FileModel } from './model';
import { TEXT_CAP } from './parse';

function derived(src: string, start: number, end: number): string {
  const t = src.slice(start, Math.min(end, start + TEXT_CAP));
  return end - start > TEXT_CAP ? t + '…' : t;
}

/** Drops a `text` only when it equals the derived slice, so unpacking restores exactly the same model. */
export function packModel(m: FileModel, src: string): string {
  const lean = { ...m, path: '', ast: null, functions: m.functions.map(f => ({ ...f, node: null })) };
  return JSON.stringify(lean, function (this: any, k: string, v: unknown) {
    if (
      k === 'text' &&
      typeof this.start === 'number' &&
      typeof this.end === 'number' &&
      ('k' in this || 'callee' in this) &&
      v === derived(src, this.start, this.end)
    )
      return undefined;
    return v;
  });
}

export function unpackModel(packed: string, path: string, src: string): FileModel | null {
  let m: FileModel;
  try {
    m = JSON.parse(packed);
  } catch {
    return null;
  }
  if (!m || !Array.isArray(m.functions) || !Array.isArray(m.calls)) return null;
  m.path = path;
  const fill = (o: any, depth: number): void => {
    if (!o || typeof o !== 'object' || depth > 40) return;
    if (Array.isArray(o)) {
      for (const x of o) fill(x, depth + 1);
      return;
    }
    if (o.text === undefined && typeof o.start === 'number' && typeof o.end === 'number' && ('k' in o || 'callee' in o))
      o.text = derived(src, o.start, o.end);
    for (const k in o) {
      const v = o[k];
      if (v && typeof v === 'object') fill(v, depth + 1);
    }
  };
  for (const key of ['calls', 'vars', 'compares', 'exports', 'returns', 'throws', 'props'] as const)
    fill((m as any)[key], 0);
  return m;
}
