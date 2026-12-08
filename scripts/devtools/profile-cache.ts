// Where does a cached scan spend its time? Walk, context, reads, digests and git.
//   node scripts/dev.mjs scripts/devtools/profile-cache.ts <project>
import { DiskSource } from '../../packages/cli/src/disk';
import { DiskScanCache } from '../../packages/cli/src/cache';
import { ScanContext } from '../../packages/core/src/context';
const root = process.argv[2];
let t = Date.now();
const src = new DiskSource(root);
console.log('walk', Date.now() - t, src.list().length);
t = Date.now();
const cache = new DiskScanCache(root);
const ctx = new ScanContext(src, new Date(), cache);
console.log('ctx', Date.now() - t);
t = Date.now();
let bytes = 0,
  nulls = 0;
for (const f of ctx.files) {
  const x = ctx.text(f);
  if (x === null) nulls++;
  else bytes += x.length;
}
console.log('read all', Date.now() - t, 'MB', (bytes / 1e6).toFixed(1), 'binary/null', nulls);
t = Date.now();
for (const f of ctx.files) ctx.digest(f);
console.log('digest all', Date.now() - t);
t = Date.now();
const tr = src.trackedFiles();
console.log('git ls-files', Date.now() - t, tr?.size);
t = Date.now();
const big = ctx.files
  .map(f => [src.size(f), f] as const)
  .sort((a, b) => b[0] - a[0])
  .slice(0, 5);
console.log(big);
