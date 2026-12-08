import { scan } from '../../../core/src/engine';
import { formatMap } from '../../../core/src/report/format';
import { toSurfaceEntry } from '../../../core/src/surface/index';
import { redact } from '../../../core/src/util/secrets';
import { DiskSource } from '../disk';
import { type Args } from '../args';
import { outputFormat } from './scan';
import { canonicalPath } from '../gate/paths';

export function runMap(a: Args): void {
  const root = canonicalPath(a._[1] ?? '.');
  const source = new DiskSource(root);
  const { routes } = scan(source, { only: ['NONE0'] });
  const entries = routes.map(toSurfaceEntry);
  const fmt = outputFormat(a);
  if (fmt === 'json') process.stdout.write(redact(JSON.stringify({ observed: true, entries }, null, 2)) + '\n');
  else process.stdout.write(formatMap(entries) + '\n');
  process.exitCode = 0;
}
