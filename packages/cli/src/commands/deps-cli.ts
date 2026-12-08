// Dependency check wiring for the CLI: network switch, fetch, cache and time budget.
import type { FileSource } from '../../../core/src/project/source';
import type { PreflightConfig } from '../../../core/src/engine';
import type { DepData } from '../../../core/src/deps/types';
import { checkDependencies } from '../../../core/src/deps/check';
import { type Args } from '../args';
import { diskDepCache } from '../cache';
import { nodeFetch } from '../net';

/** Total time for dependency lookups in a scan. */
export const SCAN_DEP_BUDGET_MS = 8000;

export function networkAllowed(a: Args, config: PreflightConfig | null): boolean {
  if (a.flags['no-network']) return false;
  if (process.env.SECURITY_PREFLIGHT_OFFLINE === '1') return false;
  if (config?.network === false) return false;
  return true;
}

export async function dependencyData(source: FileSource, a: Args, config: PreflightConfig | null): Promise<DepData> {
  const online = networkAllowed(a, config);
  const cache = a.flags['no-cache'] ? null : diskDepCache();
  const why = a.flags['no-network']
    ? '--no-network'
    : process.env.SECURITY_PREFLIGHT_OFFLINE === '1'
      ? 'SECURITY_PREFLIGHT_OFFLINE=1'
      : 'network off in the config';
  const data = await checkDependencies(source, {
    fetch: online ? nodeFetch : null,
    cache,
    budgetMs: SCAN_DEP_BUDGET_MS,
    offlineNote: why,
  });
  cache?.flush?.();
  return data;
}
