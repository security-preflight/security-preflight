import * as fs from 'node:fs';
import * as path from 'node:path';
import { PRODUCT } from '../../../core/src/product';
import { plural } from '../../../core/src/util/plural';
import { scan, loadConfig, type Baseline } from '../../../core/src/engine';
import { formatText, formatMarkdown, formatSarif } from '../../../core/src/report/format';
import type { Severity } from '../../../core/src/schema/types';
import { DiskSource } from '../disk';
import { DiskScanCache } from '../cache';
import { type Args, str } from '../args';
import { dependencyData } from './deps-cli';
import { canonicalPath } from '../gate/paths';

export function outputFormat(a: Args): 'text' | 'json' | 'md' | 'sarif' {
  if (a.flags.json) return 'json';
  const f = str(a, 'format');
  if (f === 'json' || f === 'md' || f === 'sarif' || f === 'text') return f;
  return process.stdout.isTTY ? 'text' : 'json';
}

export function useCache(a: Args): boolean {
  return !a.flags['no-cache'] && process.env.SECURITY_PREFLIGHT_NO_CACHE !== '1';
}

export async function runScan(a: Args): Promise<void> {
  const root = canonicalPath(a._[1] ?? '.');
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    process.stderr.write(`${PRODUCT.cliName}: not a directory: ${root}\n`);
    process.exitCode = 2;
    return;
  }
  const failOn = (str(a, 'fail-on') as Severity | undefined) ?? undefined;
  if (failOn && !['critical', 'high', 'medium', 'low', 'info'].includes(failOn)) {
    process.stderr.write(`--fail-on must be critical, high, medium, low or info\n`);
    process.exitCode = 2;
    return;
  }
  const source = new DiskSource(root);
  const config = loadConfig(source);
  const only = str(a, 'only')
    ?.split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const baselineFlag = a.flags['baseline'];
  const baselinePath = path.join(
    root,
    typeof baselineFlag === 'string' && baselineFlag !== 'write' ? baselineFlag : PRODUCT.baselineFile,
  );
  let baseline: Baseline | null = null;
  if (baselineFlag && baselineFlag !== 'write') {
    try {
      baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    } catch {
      process.stderr.write(`could not read baseline ${baselinePath}\n`);
      process.exitCode = 2;
      return;
    }
  }
  const changed = a.flags.changed ? source.changedFiles() : null;
  // registry lookups run first (network, with a time budget); the code scan itself is synchronous
  const deps = await dependencyData(source, a, config);
  const cache = useCache(a) ? new DiskScanCache(root) : null;
  let project: string | null = null;
  const pf = str(a, 'project');
  if (pf) {
    const abs = canonicalPath(path.resolve(root, pf));
    const rel = path.relative(root, abs).replace(/\\/g, '/');
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      process.stderr.write(`--project must be a folder inside ${root}\n`);
      process.exitCode = 2;
      return;
    }
    project = rel || '.';
  }
  const { report, all } = scan(source, {
    project,
    failOn,
    strict: !!a.flags.strict,
    only,
    experimental: !!a.flags.experimental,
    config,
    baseline,
    changed,
    surfaceFull: str(a, 'surface') === 'full',
    cache,
    deps,
  });
  if (baselineFlag === 'write') {
    const b: Baseline = {
      schema: `${PRODUCT.name}.baseline/v1`,
      findings: all
        .filter(f => !f.suppressed)
        .map(f => f.id)
        .sort(),
    };
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, JSON.stringify(b, null, 2) + '\n');
    process.stderr.write(`Wrote ${plural(b.findings.length, 'finding id')} to ${path.basename(baselinePath)}\n`);
  }
  const fmt = outputFormat(a);
  const text =
    fmt === 'json'
      ? JSON.stringify(report, null, 2)
      : fmt === 'md'
        ? formatMarkdown(report)
        : fmt === 'sarif'
          ? formatSarif(report)
          : formatText(report);
  const outFile = str(a, 'output');
  if (outFile) fs.writeFileSync(outFile, text + '\n');
  else process.stdout.write(text + '\n');
  const strict = !!a.flags.strict;
  process.exitCode = report.verdict === 'NO-GO' ? 1 : report.verdict === 'REVIEW' && strict ? 1 : 0;
}
