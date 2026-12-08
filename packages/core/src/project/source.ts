// FileSource: how the engine sees files. Disk in the CLI, memory in tests and Workers.

export interface FileSource {
  /** Display label of the scan root. */
  label: string;
  /** All files, relative posix paths, excluding the contents of skipped directories. */
  list(): string[];
  /** Directories whose contents were skipped (node_modules, .git, ...), relative posix paths. */
  skippedDirs(): string[];
  size(path: string): number;
  /** Text content, or null for binary, missing or over the size cap. */
  readText(path: string): string | null;
  /** Git-tracked files, or null when the root is not in a git repository. */
  trackedFiles(): Set<string> | null;
  /** Files listed as changed (for --changed), or null when unknown. */
  changedFiles?(): Set<string> | null;
  /** Size and modification time, when the source has them (lets a cache skip reading unchanged files). */
  stat?(path: string): { size: number; mtimeMs: number } | null;
  /** Which of these paths git ignores (all .gitignore levels), or null when git cannot tell. */
  ignoredFiles?(paths: string[]): Set<string> | null;
}

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.wrangler',
  '.next',
  '.turbo',
  '.cache',
  '.vercel',
  '.svelte-kit',
  '.parcel-cache',
  '.nuxt',
  '.expo',
  '.gradle',
  'Pods',
  '__pycache__',
  '.venv',
  'venv',
  '.idea',
  '.vscode',
  '.pnpm-store',
  '.yarn',
  'DerivedData',
]);

export const MAX_TEXT_BYTES = 8 * 1024 * 1024;

/** Media and archive types: no rule reads their content (only their names), so they are never read. */
export const BINARY_EXT =
  /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|zip|gz|tgz|bz2|xz|7z|rar|tar|woff2?|ttf|otf|eot|mp4|m4a|m4v|mp3|wav|ogg|oga|flac|aac|webm|mov|avi|mkv|avif|heic|psd|sketch|wasm|db|sqlite3?|bin|exe|dll|so|dylib|class|jar|pyc|blend|glb|gltf|fbx|riv|lottie|lockb)$/i;

export function isProbablyBinary(buf: Uint8Array): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

export class MemorySource implements FileSource {
  constructor(
    public files: Record<string, string>,
    public label = 'memory',
    private tracked: Set<string> | null = null,
    private skipped: string[] = [],
  ) {}
  list(): string[] {
    return Object.keys(this.files)
      .filter(f => !f.split('/').some(seg => SKIP_DIRS.has(seg)))
      .sort();
  }
  skippedDirs(): string[] {
    const out = new Set(this.skipped);
    for (const f of Object.keys(this.files)) {
      const segs = f.split('/');
      const i = segs.findIndex(s => SKIP_DIRS.has(s));
      if (i >= 0) out.add(segs.slice(0, i + 1).join('/'));
    }
    return [...out];
  }
  size(p: string): number {
    return this.files[p]?.length ?? 0;
  }
  readText(p: string): string | null {
    const t = this.files[p];
    if (t === undefined) return null;
    if (t.length > MAX_TEXT_BYTES) return null;
    if (t.includes('\u0000')) return null;
    return t;
  }
  trackedFiles(): Set<string> | null {
    return this.tracked;
  }
}
