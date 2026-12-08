// Disk FileSource for the CLI (Node only).
import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { SKIP_DIRS, MAX_TEXT_BYTES, isProbablyBinary, type FileSource } from '../../core/src/project/source';

const MAX_FILES = 60000;

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

export class DiskSource implements FileSource {
  readonly label: string;
  private files: string[] = [];
  private skipped: string[] = [];
  private sizes = new Map<string, number>();
  private tracked: Set<string> | null | undefined;
  private readonly maxFiles: number;
  constructor(
    readonly root: string,
    opts: { maxFiles?: number } = {},
  ) {
    this.maxFiles = opts.maxFiles ?? MAX_FILES;
    this.label = path.resolve(root);
    this.walk('');
    this.files.sort();
  }

  private walk(rel: string): void {
    if (this.files.length >= this.maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(path.join(this.root, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const r = rel ? rel + '/' + e.name : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) {
          this.skipped.push(r);
          continue;
        }
        // Another working copy (git worktree) inside this one: scanned on its own, not here.
        if (r === '.claude/worktrees' || isFile(path.join(this.root, r, '.git'))) {
          this.skipped.push(r);
          continue;
        }
        // A browser profile (Chrome/Playwright user data dir) is tool state, not the app.
        if (
          isFile(path.join(this.root, r, 'Local State')) ||
          (isFile(path.join(this.root, r, 'Preferences')) && isFile(path.join(this.root, r, 'Cookies')))
        ) {
          this.skipped.push(r);
          continue;
        }
        this.walk(r);
      } else if (e.isFile()) {
        this.files.push(r);
      }
      if (this.files.length >= this.maxFiles) return;
    }
  }

  list(): string[] {
    return this.files;
  }
  skippedDirs(): string[] {
    return this.skipped;
  }
  size(p: string): number {
    if (!this.sizes.has(p)) {
      try {
        this.sizes.set(p, fs.statSync(path.join(this.root, p)).size);
      } catch {
        this.sizes.set(p, 0);
      }
    }
    return this.sizes.get(p)!;
  }
  stat(p: string): { size: number; mtimeMs: number } | null {
    try {
      const st = fs.statSync(path.join(this.root, p));
      this.sizes.set(p, st.size);
      return { size: st.size, mtimeMs: st.mtimeMs };
    } catch {
      return null;
    }
  }
  readText(p: string): string | null {
    const size = this.size(p);
    if (size > MAX_TEXT_BYTES) return null;
    try {
      // look at the first 8 KB before reading a large file whole: most large files are binary
      if (size > 64 * 1024) {
        const fd = fs.openSync(path.join(this.root, p), 'r');
        try {
          const head = Buffer.alloc(8000);
          const n = fs.readSync(fd, head, 0, 8000, 0);
          if (isProbablyBinary(head.subarray(0, n))) return null;
        } finally {
          fs.closeSync(fd);
        }
      }
      const buf = fs.readFileSync(path.join(this.root, p));
      if (isProbablyBinary(buf)) return null;
      return buf.toString('utf8');
    } catch {
      return null;
    }
  }
  trackedFiles(): Set<string> | null {
    if (this.tracked !== undefined) return this.tracked;
    try {
      const prefix = execFileSync('git', ['rev-parse', '--show-prefix'], {
        cwd: this.root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      const out = execFileSync('git', ['ls-files', '-z'], {
        cwd: this.root,
        encoding: 'utf8',
        maxBuffer: 256 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      void prefix;
      this.tracked = new Set(out.split('\0').filter(Boolean));
    } catch {
      this.tracked = null;
    }
    return this.tracked;
  }
  ignoredFiles(paths: string[]): Set<string> | null {
    if (!paths.length) return new Set();
    if (this.trackedFiles() === null) return null;
    try {
      const out = execFileSync('git', ['check-ignore', '--stdin'], {
        cwd: this.root,
        input: paths.join('\n') + '\n',
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      return new Set(
        out
          .split(/\r?\n/)
          .filter(Boolean)
          .map(s => s.replace(/\\/g, '/')),
      );
    } catch (e: any) {
      // exit code 1 means none ignored
      if (e && e.status === 1) return new Set();
      return null;
    }
  }
  changedFiles(): Set<string> | null {
    try {
      const a = execFileSync('git', ['diff', '--name-only', 'HEAD', '--relative'], {
        cwd: this.root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const b = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], {
        cwd: this.root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return new Set([...a.split(/\r?\n/), ...b.split(/\r?\n/)].filter(Boolean));
    } catch {
      return null;
    }
  }
}
