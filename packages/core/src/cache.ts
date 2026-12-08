// Cache interface for parsed file facts and scan results. The engine never touches the disk:
// the CLI supplies a cache in the user's cache directory, a Worker could supply its own.

/** Set at bundle time to a hash of the engine sources; unbundled runs (tests) get a unique value, so nothing is reused. */
declare const __ENGINE_FINGERPRINT__: string | undefined;
export const ENGINE_FINGERPRINT: string =
  typeof __ENGINE_FINGERPRINT__ === 'string'
    ? __ENGINE_FINGERPRINT__
    : `dev-${Date.now()}-${Math.random().toString(36).slice(2)}`;

export interface ScanCache {
  /** Content digest (hex). Must be collision resistant (sha1 or better). */
  digest(text: string): string;
  /** Facts about one file's content: kind is 'model' (parsed code facts) or 'secrets' (secret-format matches, offsets only). */
  getFact<T>(kind: string, digest: string): T | undefined;
  setFact<T>(kind: string, digest: string, value: T): void;
  /** Scan-level results: one slot per scan root, valid only for the exact key. */
  getResult<T>(slot: string, key: string): T | undefined;
  setResult<T>(slot: string, key: string, value: T): void;
  /** Persist pending writes (called once at the end of a scan). */
  flush?(): void;
}

/** In-memory cache for tests and Workers. */
export class MemoryCache implements ScanCache {
  facts = new Map<string, unknown>();
  results = new Map<string, { key: string; value: unknown }>();
  constructor(private hash: (s: string) => string) {}
  digest(text: string): string {
    return this.hash(text);
  }
  getFact<T>(kind: string, d: string): T | undefined {
    const v = this.facts.get(kind + ':' + d);
    return v === undefined ? undefined : (structuredClone(v) as T);
  }
  setFact<T>(kind: string, d: string, value: T): void {
    this.facts.set(kind + ':' + d, structuredClone(value));
  }
  getResult<T>(slot: string, key: string): T | undefined {
    const r = this.results.get(slot);
    return r && r.key === key ? (structuredClone(r.value) as T) : undefined;
  }
  setResult<T>(slot: string, key: string, value: T): void {
    this.results.set(slot, { key, value: structuredClone(value) });
  }
}
