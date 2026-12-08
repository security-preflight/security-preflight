// Shared plumbing for the DEP rules: judge each dependency once per scan, then hand each rule its hits.
import type { ScanContext, RawFinding } from '../../context';
import type { Project } from '../../project/detect';
import type { DepData, DepDecl } from '../../deps/types';
import { judgeDecl, type DepHit, type DepRuleId } from '../../deps/judge';
import { lineOf } from '../helpers';
import { PRODUCT } from '../../product';

const memo = new WeakMap<DepData, Array<{ decl: DepDecl; hits: DepHit[] }>>();

function judged(ctx: ScanContext, data: DepData): Array<{ decl: DepDecl; hits: DepHit[] }> {
  let j = memo.get(data);
  if (!j) {
    j = data.inventory.decls.map(decl => ({ decl, hits: judgeDecl(decl, data, ctx.now) }));
    memo.set(data, j);
  }
  return j;
}

export function inProject(ctx: ScanContext, p: Project, file: string): boolean {
  return ctx.projectOf(file).root === p.root;
}

export function packagesCommand(d: DepDecl): string {
  return `${PRODUCT.cliName} packages ${d.ecosystem}:${d.name}${d.version ? (d.ecosystem === 'pypi' ? '==' : '@') + d.version : ''}`;
}

/** Findings for one rule: one per direct package; transitive ones grouped per lockfile (DEP002, DEP003). */
export function depFindings(ctx: ScanContext, p: Project, data: DepData | null, rule: DepRuleId): RawFinding[] {
  if (!data) return [];
  const out: RawFinding[] = [];
  const transitive = new Map<string, Array<{ decl: DepDecl; hit: DepHit }>>();
  for (const { decl, hits } of judged(ctx, data)) {
    if (!inProject(ctx, p, decl.file)) continue;
    for (const hit of hits) {
      if (hit.rule !== rule) continue;
      if (!decl.direct) {
        let l = transitive.get(decl.file);
        if (!l) {
          l = [];
          transitive.set(decl.file, l);
        }
        l.push({ decl, hit });
        continue;
      }
      const ev =
        decl.line > 0 ? lineOf(ctx, decl.file, decl.line) || `${decl.name} ${decl.spec}` : `${decl.name} ${decl.spec}`;
      out.push({
        rule,
        project: p.root,
        file: decl.file,
        line: Math.max(1, decl.line),
        evidence: ev,
        group: `${decl.ecosystem}:${decl.name}`,
        anchor: `${decl.ecosystem}:${decl.name}`,
        status: hit.status,
        severity: hit.severity,
        title: hit.title,
        why: `${hit.reason}.${hit.closest && hit.closest !== decl.name ? ` Closest real package: ${hit.closest}.` : ''}`,
        verify: `${packagesCommand(decl)}   # expect ok`,
        codeText: `${decl.ecosystem}:${decl.name}@${decl.version ?? decl.spec}`,
      });
    }
  }
  // production and development-only packages are separate findings: only the first can block a deploy
  const split = new Map<string, { file: string; dev: boolean; list: Array<{ decl: DepDecl; hit: DepHit }> }>();
  for (const [file, l] of transitive)
    for (const x of l) {
      const k = `${file}|${x.decl.dev}`;
      let g = split.get(k);
      if (!g) {
        g = { file, dev: x.decl.dev, list: [] };
        split.set(k, g);
      }
      g.list.push(x);
    }
  const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  for (const { file, dev, list } of split.values()) {
    list.sort((a, b) => RANK[b.hit.severity] - RANK[a.hit.severity] || a.decl.name.localeCompare(b.decl.name));
    const sev = list[0].hit.severity;
    const names = list.map(x => `${x.decl.name}@${x.decl.version}`);
    const one = list.length === 1;
    const what =
      rule === 'DEP002'
        ? one
          ? 'known malicious package'
          : 'known malicious packages'
        : one
          ? 'package with known vulnerabilities'
          : 'packages with known vulnerabilities';
    out.push({
      rule,
      project: p.root,
      file,
      line: 1,
      evidence: `${list.length} transitive${dev ? ' development-only' : ''} ${what}: ${names.slice(0, 8).join(', ')}${names.length > 8 ? ` and ${names.length - 8} more` : ''}`,
      group: dev ? 'transitive-dev' : 'transitive',
      anchor: dev ? 'transitive-dev' : 'transitive',
      status: 'confirmed',
      severity: sev,
      title: `${list.length} transitive${dev ? ' development-only' : ''} dependenc${list.length > 1 ? 'ies are' : 'y is'} ${rule === 'DEP002' ? 'known malware' : 'known vulnerable'}`,
      why: list
        .slice(0, 5)
        .map(x => `${x.decl.name}@${x.decl.version}: ${x.hit.reason}`)
        .join(' | ')
        .slice(0, 900),
      verify:
        rule === 'DEP002'
          ? 'Remove the package that pulls it in, reinstall, and scan again.'
          : 'Update the packages that pull these in (npm update / npm audit fix, uv lock --upgrade-package), then scan again.',
      codeText: names.sort().join(','),
    });
  }
  return out;
}

export { lineOf };
