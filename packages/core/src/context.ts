// Scan context: shared, lazily computed views of the files for every rule.
import type { FileSource } from './project/source';
import { BINARY_EXT } from './project/source';
import { CODE_EXT, detectProjects, resolveImport, under, type Project } from './project/detect';
import { buildModel, lineIndex } from './code/parse';
import { packModel, unpackModel } from './code/codec';
import type { FileModel } from './code/model';
import type { RouteInfo } from './surface/types';
import type { Severity, FindingStatus, ReviewQuestion } from './schema/types';
import type { ScanCache } from './cache';
import { redact } from './util/secrets';

export interface RawFinding {
  rule: string;
  project: string;
  file: string;
  line: number;
  endLine?: number;
  /** One line of evidence; redacted before output. */
  evidence: string;
  /** Normalised anchor for the finding id; defaults to the evidence without whitespace. */
  anchor?: string;
  /** Findings with the same rule, file and group form one finding. Defaults to the file. */
  group?: string;
  status: FindingStatus;
  severity?: Severity;
  title?: string;
  why?: string;
  review?: ReviewQuestion;
  verify?: string;
  surface?: string[];
  /** needs_review only: must be answered once before the verdict can be GO. */
  blocking?: boolean;
  /** Text whose hash anchors a dismissal; defaults to the route handlers in `surface`, or the cited lines. */
  codeText?: string;
}

const MAX_PARSE_BYTES = 6 * 1024 * 1024;

export class ScanContext {
  readonly files: string[];
  readonly fileSet: Set<string>;
  readonly projects: Project[];
  private texts = new Map<string, string | null>();
  private models = new Map<string, FileModel | null>();
  routes: RouteInfo[] = [];
  errors: Array<{ file: string; message: string }> = [];
  parsedCount = 0;
  /** Models and secret facts served from the cache in this scan. */
  modelHits = 0;
  factHits = 0;
  private digests = new Map<string, string>();
  private reachDone = new Set<string>();

  constructor(
    readonly source: FileSource,
    readonly now: Date = new Date(),
    readonly cache: ScanCache | null = null,
  ) {
    this.files = source.list();
    this.fileSet = new Set(this.files);
    this.projects = detectProjects(source, this.files);
  }

  /** Content digest of a file (needs a cache: the digest function comes from it). */
  digest(path: string): string {
    let d = this.digests.get(path);
    if (d === undefined) {
      // media and archives: rules use their names only, so their content is not read (it is slow on large sites)
      if (BINARY_EXT.test(path)) {
        d = 'bin';
        this.digests.set(path, d);
        return d;
      }
      if (!this.cache) {
        this.digests.set(path, '');
        return '';
      }
      // stat index, as git does it: same size and mtime -> same digest, unless the entry was written
      // within 2 s of the file's mtime (a change in the same clock tick could hide behind an equal mtime)
      const st = this.source.stat?.(path) ?? null;
      const known = st ? this.cache.getFact<{ s: number; m: number; d: string; w: number }>('stat', path) : undefined;
      if (st && known && known.s === st.size && known.m === st.mtimeMs && st.mtimeMs < known.w - 2000) d = known.d;
      else {
        const t = this.text(path);
        d = this.cache.digest(t ?? '\u0000binary:' + this.source.size(path));
        if (st) this.cache.setFact('stat', path, { s: st.size, m: st.mtimeMs, d, w: Date.now() });
      }
      this.digests.set(path, d);
    }
    return d;
  }

  text(path: string): string | null {
    if (!this.texts.has(path)) {
      let t: string | null = null;
      try {
        t = this.source.readText(path);
      } catch {
        t = null;
      }
      if (t !== null && t.charCodeAt(0) === 0xfeff) t = t.slice(1);
      this.texts.set(path, t);
    }
    return this.texts.get(path) ?? null;
  }

  private lineIdx = new Map<string, (pos: number) => number>();
  lineAt(path: string, pos: number): number {
    let f = this.lineIdx.get(path);
    if (!f) {
      f = lineIndex(this.text(path) ?? '');
      this.lineIdx.set(path, f);
    }
    return f(pos);
  }

  private lineCache = new Map<string, string[]>();
  lines(path: string): string[] {
    let l = this.lineCache.get(path);
    if (!l) {
      const t = this.text(path);
      l = t === null ? [] : t.split(/\r?\n/);
      this.lineCache.set(path, l);
    }
    return l;
  }

  isMinified(path: string): boolean {
    if (/\.min\.(js|mjs|css)$/.test(path)) return true;
    const t = this.text(path);
    if (!t || t.length < 2000) return false;
    const lines = t.length / t.split('\n').length;
    return lines > 300;
  }

  isCode(path: string): boolean {
    return CODE_EXT.test(path) && !/\.d\.[mc]?ts$/.test(path);
  }

  model(path: string): FileModel | null {
    if (this.models.has(path)) return this.models.get(path)!;
    let m: FileModel | null = null;
    if (this.isCode(path)) {
      const t = this.text(path);
      if (t !== null && t.length <= MAX_PARSE_BYTES && !this.isMinified(path)) {
        // the parser plugins depend on the extension, so it is part of the key
        const key = this.cache ? this.digest(path) + '.' + (/\.(\w+)$/.exec(path)?.[1] ?? '').toLowerCase() : '';
        const packed = this.cache ? this.cache.getFact<string>('model', key) : undefined;
        const cached = typeof packed === 'string' ? unpackModel(packed, path, t) : null;
        if (cached && cached.parsed) {
          m = this.hydrate(cached, path, t);
          this.modelHits++;
        } else {
          try {
            m = buildModel(path, t);
            this.parsedCount++;
            if (!m.parsed)
              this.errors.push({ file: path, message: `could not parse (${m.parseError}); text rules only` });
            // Files holding a secret-looking value are never written to the cache.
            else if (this.cache && redact(t) === t) this.cache.setFact('model', key, packModel(m, t));
          } catch (e: any) {
            this.errors.push({ file: path, message: `parser crashed: ${String(e?.message || e).slice(0, 120)}` });
            m = null;
          }
        }
      }
    }
    this.models.set(path, m);
    return m;
  }

  /** A cached model has no syntax tree; the surface extractor gets one on first use by parsing again. */
  private hydrate(m: FileModel, path: string, text: string): FileModel {
    m.path = path;
    let full: FileModel | null = null;
    const load = (): FileModel => {
      if (!full) {
        full = buildModel(path, text);
        this.parsedCount++;
      }
      return full;
    };
    Object.defineProperty(m, 'ast', { get: () => load().ast, enumerable: false, configurable: true });
    for (const f of m.functions)
      Object.defineProperty(f, 'node', {
        get: () => load().functions[f.id - 1]?.node ?? null,
        enumerable: false,
        configurable: true,
      });
    return m;
  }

  projectOf(path: string): Project {
    let best = this.projects[0];
    for (const p of this.projects) if (under(path, p.root) && p.root.length >= best.root.length) best = p;
    return best;
  }

  /** Is the file inside a directory served as static files? */
  isPublic(path: string): boolean {
    const p = this.projectOf(path);
    return p.publicDirs.some(d => under(path, d)) && !/(^|\/)_worker\.js(\/|$)|(^|\/)dist\/server\//.test(path);
  }

  private computeReachable(p: Project): void {
    if (this.reachDone.has(p.root)) return;
    this.reachDone.add(p.root);
    const seen = new Set<string>();
    const queue = [...p.entries];
    while (queue.length) {
      const f = queue.shift()!;
      if (seen.has(f)) continue;
      seen.add(f);
      if (seen.size > 5000) break;
      const m = this.model(f);
      if (!m) continue;
      for (const imp of m.imports) {
        const r = resolveImport(f, imp.source, this.fileSet);
        if (r && !seen.has(r) && this.isCode(r)) queue.push(r);
      }
    }
    if (!p.entries.length) {
      // No entry found: treat server-looking source as reachable, never tests, scripts or public files.
      for (const f of p.codeFiles) {
        const r = p.root === '.' ? f : f.slice(p.root.length + 1);
        if (
          /^(src|functions|server|worker|api)\//.test(r) &&
          !/(^|\/)(tests?|__tests__|scripts?|migrations?|fixtures?|e2e)\//.test(r) &&
          !/\.(test|spec)\./.test(r) &&
          !p.publicDirs.some(d => under(f, d))
        )
          seen.add(f);
      }
      p.entryNote = p.entryNote ? p.entryNote + '; no entry found, using src/**' : 'no entry found, using src/**';
    }
    p.reachable = seen;
  }

  reachableFiles(p: Project): string[] {
    this.computeReachable(p);
    return [...p.reachable].sort();
  }
}
