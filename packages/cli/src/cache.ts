// On-disk caches in the user's cache directory (never inside the scanned project).
//   facts/model/<2>/<digest>.<ext>.json   parsed code facts, shared by every project (keyed by content digest)
//   packs/<root>-secrets.json             secret-format matches (offsets only) for one scan root
//   results/<root>.json                   the last scan result of one root, valid only for its exact input key
//   deps/<2>/<key>.json                   registry and advisory responses with a time to live
// Writes go to a temporary file and are renamed into place, so two scans at once never read half a file;
// a file that fails to parse is a miss. The directory is pruned (oldest first) when it grows past the cap.
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { PRODUCT } from '../../core/src/product';
import type { ScanCache } from '../../core/src/cache';
import { ENGINE_FINGERPRINT } from '../../core/src/cache';
import type { DepCache } from '../../core/src/deps/types';
import { canonicalPath } from './gate/paths';

const DEFAULT_MAX_MB = 512;

/** The cache folder, in its canonical spelling. */
export function cacheRoot(): string {
  return canonicalPath(cacheRootAsSet());
}

function cacheRootAsSet(): string {
  const env = process.env.SECURITY_PREFLIGHT_CACHE_DIR;
  if (env) return path.resolve(env);
  if (process.platform === 'win32')
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), PRODUCT.name, 'Cache');
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Caches', PRODUCT.name);
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), PRODUCT.name);
}

export function sha1(s: string): string {
  return createHash('sha1').update(s).digest('hex');
}

function readJson<T>(file: string): T | undefined {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as T;
  } catch {
    return undefined;
  }
}

let tmpSeq = 0;
function writeAtomic(file: string, text: string): boolean {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.${Date.now()}.${tmpSeq++}.tmp`;
    fs.writeFileSync(tmp, text);
    try {
      fs.renameSync(tmp, file);
    } catch {
      try {
        fs.unlinkSync(tmp);
      } catch {
        /* another scan holds it */
      }
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Delete the oldest files until the cache is under 80 % of the cap. Cheap enough to run after a scan that wrote. */
export function pruneCache(
  dir = cacheRoot(),
  maxBytes = (Number(process.env.SECURITY_PREFLIGHT_CACHE_MAX_MB) || DEFAULT_MAX_MB) * 1024 * 1024,
): { bytes: number; removed: number } {
  const files: Array<{ p: string; size: number; mtime: number }> = [];
  const walk = (d: string, depth: number) => {
    let es: fs.Dirent[] = [];
    try {
      es = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of es) {
      const p = path.join(d, e.name);
      if (e.isDirectory() && depth < 4) walk(p, depth + 1);
      else if (e.isFile()) {
        try {
          const st = fs.statSync(p);
          files.push({ p, size: st.size, mtime: st.mtimeMs });
        } catch {
          /* gone */
        }
      }
    }
  };
  walk(dir, 0);
  let bytes = files.reduce((s, f) => s + f.size, 0);
  let removed = 0;
  if (bytes <= maxBytes) return { bytes, removed };
  files.sort((a, b) => a.mtime - b.mtime);
  for (const f of files) {
    if (bytes <= maxBytes * 0.8) break;
    try {
      fs.unlinkSync(f.p);
      bytes -= f.size;
      removed++;
    } catch {
      /* in use */
    }
  }
  return { bytes, removed };
}

/** Scan cache for one scan root. */
export class DiskScanCache implements ScanCache {
  private readonly dir: string;
  private readonly root: string;
  private readonly slotId: string;
  /** Per-root packs: secret matches by content digest, and the stat index (path -> size, mtime, digest). */
  private packs = new Map<string, { loaded: Record<string, unknown>; used: Record<string, unknown>; dirty: boolean }>();
  private wrote = false;

  /** False for unbundled dev builds without a fingerprint, unless a cache directory is set explicitly. */
  readonly enabled: boolean;

  constructor(rootLabel: string, dir = cacheRoot()) {
    // facts and results of one engine build never serve another: one folder per fingerprint
    this.dir = path.join(dir, 'scan-' + ENGINE_FINGERPRINT.replace(/[^\w-]/g, '').slice(0, 24));
    this.enabled = !ENGINE_FINGERPRINT.startsWith('dev-') || !!process.env.SECURITY_PREFLIGHT_CACHE_DIR;
    this.root = dir;
    this.slotId = sha1('root:' + path.resolve(rootLabel)).slice(0, 20);
  }

  digest(text: string): string {
    return sha1(text);
  }

  private pack(kind: string) {
    let p = this.packs.get(kind);
    if (!p) {
      p = {
        loaded: readJson<Record<string, unknown>>(path.join(this.dir, 'packs', `${this.slotId}-${kind}.json`)) ?? {},
        used: {},
        dirty: false,
      };
      this.packs.set(kind, p);
    }
    return p;
  }

  getFact<T>(kind: string, d: string): T | undefined {
    if (!this.enabled) return undefined;
    if (PACKED.has(kind)) {
      const p = this.pack(kind);
      const v = p.loaded[d];
      if (v !== undefined) p.used[d] = v;
      return v as T | undefined;
    }
    const file = this.factFile(kind, d);
    const v = readJson<T>(file);
    if (v !== undefined) {
      // keep recently used facts young for pruning (at most once a day per file)
      try {
        const st = fs.statSync(file);
        if (Date.now() - st.mtimeMs > 86400_000) fs.utimesSync(file, new Date(), new Date());
      } catch {
        /* ignore */
      }
    }
    return v;
  }

  setFact<T>(kind: string, d: string, value: T): void {
    if (!this.enabled) return;
    if (PACKED.has(kind)) {
      const p = this.pack(kind);
      p.used[d] = value;
      p.dirty = true;
      return;
    }
    if (writeAtomic(this.factFile(kind, d), JSON.stringify(value))) this.wrote = true;
  }

  getResult<T>(slot: string, key: string): T | undefined {
    if (!this.enabled) return undefined;
    const r = readJson<{ key: string; value: T }>(path.join(this.dir, 'results', `${this.slotId}.json`));
    void slot;
    return r && r.key === key ? r.value : undefined;
  }

  setResult<T>(slot: string, key: string, value: T): void {
    void slot;
    if (!this.enabled) return;
    if (writeAtomic(path.join(this.dir, 'results', `${this.slotId}.json`), JSON.stringify({ key, value })))
      this.wrote = true;
  }

  flush(): void {
    // a pack keeps exactly the entries used in this scan, so stale ones drop out by themselves
    for (const [kind, p] of this.packs) {
      const seen = Object.keys(p.used).length;
      if (p.dirty || (seen > 0 && seen !== Object.keys(p.loaded).length)) {
        if (writeAtomic(path.join(this.dir, 'packs', `${this.slotId}-${kind}.json`), JSON.stringify(p.used)))
          this.wrote = true;
      }
      p.loaded = p.used;
      p.used = {};
      p.dirty = false;
    }
    if (this.wrote) pruneCache(this.root);
    this.wrote = false;
  }

  private factFile(kind: string, d: string): string {
    const safe = d.replace(/[^\w.-]/g, '_');
    return path.join(this.dir, 'facts', kind, safe.slice(0, 2), safe + '.json');
  }
}

const PACKED = new Set(['secrets', 'stat']);

/** Registry response cache: one pack file of { key: { until, value } }; expired entries are dropped when it is written. */
export class DiskDepCache implements DepCache {
  private entries: Record<string, { until: number; value: unknown }> | null = null;
  private fresh: Record<string, { until: number; value: unknown }> = {};
  private readonly file: string;
  constructor(dir = path.join(cacheRoot(), 'deps')) {
    this.file = path.join(dir, 'responses.json');
  }
  private load() {
    if (!this.entries) this.entries = readJson<Record<string, { until: number; value: unknown }>>(this.file) ?? {};
    return this.entries;
  }
  get(key: string): unknown | undefined {
    const r = this.fresh[key] ?? this.load()[key];
    return r && r.until >= Date.now() ? r.value : undefined;
  }
  set(key: string, value: unknown, ttlMs: number): void {
    this.fresh[key] = { until: Date.now() + ttlMs, value };
  }
  flush(): void {
    if (!Object.keys(this.fresh).length) return;
    // merge with what another scan may have written meanwhile, then drop what has expired
    const now = Date.now();
    const merged = { ...(readJson<Record<string, { until: number; value: unknown }>>(this.file) ?? {}), ...this.fresh };
    for (const k of Object.keys(merged)) if (merged[k].until < now) delete merged[k];
    if (writeAtomic(this.file, JSON.stringify(merged))) pruneCache(path.dirname(path.dirname(this.file)));
    this.entries = merged;
    this.fresh = {};
  }
}

export function diskDepCache(): DiskDepCache {
  return new DiskDepCache();
}
