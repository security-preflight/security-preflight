// DEP007: offline facts from the inventory (no network needed).
import type { ScanContext, RawFinding } from '../../context';
import type { Project } from '../../project/detect';
import type { DepData } from '../../deps/types';
import { inProject, lineOf } from './common';

const TITLES: Record<string, string> = {
  no_lockfile: 'No lockfile: installs resolve different versions each time',
  lock_untracked: 'Lockfile not tracked by git',
  wildcard: 'Dependency accepts any version',
  git: 'Dependency installed from a git repository',
  url: 'Dependency installed from a URL',
  unpinned: 'Python requirements not pinned and no lockfile',
};

export function dep007(ctx: ScanContext, p: Project, data: DepData | null): RawFinding[] {
  if (!data) return [];
  const out: RawFinding[] = [];
  for (const i of data.inventory.issues) {
    if (!inProject(ctx, p, i.file)) continue;
    out.push({
      rule: 'DEP007',
      project: p.root,
      file: i.file,
      line: Math.max(1, i.line),
      evidence: (i.line > 0 ? lineOf(ctx, i.file, i.line) : '') || i.detail,
      group: i.kind,
      anchor: `${i.kind}:${i.name ?? i.file}`,
      status: 'confirmed',
      severity: 'low',
      title: i.name ? `${TITLES[i.kind]}: ${i.name}` : TITLES[i.kind],
      why: i.detail + '.',
      codeText: `${i.kind}:${i.name ?? ''}:${i.detail}`,
    });
  }
  return out;
}
