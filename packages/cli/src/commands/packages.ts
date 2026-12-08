// `packages`: check package names before installing them (or the dependencies of one manifest).
import * as fs from 'node:fs';
import * as path from 'node:path';
import { PRODUCT } from '../../../core/src/product';
import { MemorySource } from '../../../core/src/project/source';
import { collectInventory, parsePackageArgs } from '../../../core/src/deps/manifests';
import { lookupDependencies } from '../../../core/src/deps/check';
import { judgeDecl, testNameKind, verdictFor, type PackageVerdict } from '../../../core/src/deps/judge';
import type { DepDecl, DepInventory } from '../../../core/src/deps/types';
import { factKey } from '../../../core/src/deps/types';
import { type Args, str } from '../args';
import { diskDepCache } from '../cache';
import { nodeFetch } from '../net';
import { networkAllowed } from './deps-cli';
import { outputFormat } from './scan';
import { canonicalPath } from '../gate/paths';

const PACKAGES_BUDGET_MS = 15000;
const SIBLINGS = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  '.npmrc',
  '.yarnrc.yml',
  'uv.lock',
  'poetry.lock',
  'Pipfile.lock',
];

export async function runPackages(a: Args): Promise<void> {
  const manifest = str(a, 'manifest');
  let inv: DepInventory;
  if (manifest) {
    const file = canonicalPath(manifest);
    if (!fs.existsSync(file)) {
      process.stderr.write(`no such file: ${manifest}\n`);
      process.exitCode = 2;
      return;
    }
    const files: Record<string, string> = { [path.basename(file)]: fs.readFileSync(file, 'utf8') };
    for (const s of SIBLINGS) {
      const p = path.join(path.dirname(file), s);
      if (fs.existsSync(p) && fs.statSync(p).size < 64 * 1024 * 1024) files[s] = fs.readFileSync(p, 'utf8');
    }
    inv = collectInventory(new MemorySource(files, path.dirname(file)));
    inv.decls = inv.decls.filter(d => d.direct);
  } else {
    const names = a._.slice(1);
    if (!names.length) {
      process.stderr.write(
        `usage: ${PRODUCT.cliName} packages <npm:name[@version] | pypi:name[==version] | name> ... | --manifest <file>\n`,
      );
      process.exitCode = 2;
      return;
    }
    const { decls, errors } = parsePackageArgs(names);
    if (errors.length) {
      process.stderr.write(errors.join('\n') + '\n');
      process.exitCode = 2;
      return;
    }
    inv = { manifests: [], decls, issues: [] };
  }
  const online = networkAllowed(a, null);
  // the built-in test names are answered without the network
  const onlyTests = inv.decls.length > 0 && inv.decls.every(d => testNameKind(d.name));
  if (!online && !onlyTests) {
    process.stderr.write(`${PRODUCT.cliName} packages needs the network (registry lookups); it is off.\n`);
    process.exitCode = 2;
    return;
  }
  const cache = a.flags['no-cache'] || onlyTests ? null : diskDepCache();
  const t0 = Date.now();
  const data = await lookupDependencies(inv, {
    fetch: onlyTests ? null : nodeFetch,
    cache,
    budgetMs: PACKAGES_BUDGET_MS,
  });
  if (onlyTests) {
    data.report.status = 'complete';
    delete data.report.note;
  }
  cache?.flush();
  const now = new Date();
  const seen = new Set<string>();
  const rows: Array<{
    ecosystem: string;
    name: string;
    version: string | null;
    verdict: PackageVerdict;
    reasons: Array<{
      rule: string;
      severity: string;
      status: string;
      title: string;
      reason: string;
      closest?: string | null;
    }>;
    private?: string;
  }> = [];
  for (const d of inv.decls as DepDecl[]) {
    const k = `${d.ecosystem}:${d.name}@${d.version ?? ''}`;
    if (seen.has(k)) continue;
    seen.add(k);
    if (d.kind !== 'registry') continue;
    const hits = judgeDecl(d, data, now);
    const f = data.facts[factKey(d.ecosystem, d.name)];
    const lookedUp = !!f && f.status !== 'error';
    rows.push({
      ecosystem: d.ecosystem,
      name: d.name,
      version: d.version,
      verdict: d.privateRegistry ? 'unknown' : verdictFor(hits, lookedUp),
      reasons: hits.map(h => ({
        rule: h.rule,
        severity: h.severity,
        status: h.status,
        title: h.title,
        reason: h.reason,
        closest: h.closest ?? undefined,
      })),
      ...(d.privateRegistry ? { private: `served by ${d.privateRegistry}; not looked up publicly` } : {}),
    });
  }
  const out = {
    schema: `${PRODUCT.name}.packages/v1`,
    status: data.report.status,
    note: data.report.note,
    ms: Date.now() - t0,
    packages: rows,
  };
  if (outputFormat(a) === 'json') process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  else {
    const lines: string[] = [
      `${PRODUCT.displayName} packages · ${rows.length} checked · ${((Date.now() - t0) / 1000).toFixed(1)} s${data.report.status === 'incomplete' ? ` · INCOMPLETE (${data.report.note})` : ''}`,
    ];
    for (const r of rows) {
      lines.push(
        `${r.verdict.toUpperCase().padEnd(8)} ${r.ecosystem}:${r.name}${r.version ? '@' + r.version : ''}${r.private ? `  (${r.private})` : ''}`,
      );
      // The reason follows a full stop, so it starts with a capital letter.
      for (const h of r.reasons)
        lines.push(
          `         ${h.rule} ${h.severity}: ${h.title}. ${h.reason.charAt(0).toUpperCase()}${h.reason.slice(1)}${h.closest && h.closest !== r.name ? ` (closest real package: ${h.closest})` : ''}`,
        );
    }
    process.stdout.write(lines.join('\n') + '\n');
  }
  const block = rows.some(r => r.verdict === 'block');
  const caution = rows.some(r => r.verdict === 'caution' || r.verdict === 'unknown');
  process.exitCode = block || (a.flags.strict && caution) ? 1 : 0;
}
