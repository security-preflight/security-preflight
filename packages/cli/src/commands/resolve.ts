import * as fs from 'node:fs';
import * as path from 'node:path';
import { PRODUCT } from '../../../core/src/product';
import { scan, type PreflightConfig } from '../../../core/src/engine';
import type { Finding } from '../../../core/src/schema/types';
import { stripJsonc } from '../../../core/src/project/wrangler';
import { DiskSource } from '../disk';
import { type Args, str } from '../args';
import { dependencyData, networkAllowed } from './deps-cli';
import { createHash } from 'node:crypto';
import { canonicalPath, projectRoot } from '../gate/paths';
import { loadState, saveState } from '../gate/settings';

/** A blocking review is dismissed only with a reason that says why the code is safe. */
const MIN_BLOCKING_REASON = 20;

export async function runResolve(a: Args): Promise<void> {
  const id = a._[1];
  const reason = str(a, 'dismiss');
  if (!id || !/^f_[a-z0-9]{6}$/.test(id) || !reason || !reason.trim()) {
    process.stderr.write(`usage: ${PRODUCT.cliName} resolve <finding id> --dismiss "<reason>" [path]\n`);
    process.exitCode = 2;
    return;
  }
  const root = canonicalPath(a._[2] ?? '.');
  const source = new DiskSource(root);
  let f: Finding | undefined = scan(source, { config: null, experimental: true }).all.find(x => x.id === id);
  // dependency findings exist only with registry data
  if (!f && networkAllowed(a, null)) {
    const deps = await dependencyData(source, a, null);
    f = scan(source, { config: null, experimental: true, deps }).all.find(x => x.id === id);
  }
  if (!f) {
    process.stderr.write(`finding ${id} not found in ${root}\n`);
    process.exitCode = 2;
    return;
  }
  if (f.blocking && reason.trim().length < MIN_BLOCKING_REASON) {
    process.stderr.write(
      `${id} is a blocking review: the reason must say what makes it safe (at least ${MIN_BLOCKING_REASON} characters), for example "protected by a Cloudflare Access policy on /api/admin/*"\n`,
    );
    process.exitCode = 2;
    return;
  }
  const file = path.join(root, PRODUCT.configFile);
  let cfg: PreflightConfig = {};
  if (fs.existsSync(file)) {
    try {
      cfg = JSON.parse(stripJsonc(fs.readFileSync(file, 'utf8')));
    } catch {
      process.stderr.write(`${PRODUCT.configFile} is not valid JSON; not changed\n`);
      process.exitCode = 2;
      return;
    }
  }
  cfg.ignore = (cfg.ignore ?? []).filter(i => i.finding !== id);
  // The code hash ties the dismissal to the code as it is now: a change to that code reopens the question.
  // who: agent when the gate saw this resolve command a moment ago, user otherwise
  const st = loadState(projectRoot(root));
  const now = new Date();
  const seen = st?.pendingDismiss?.find(p => p.id === id && now.getTime() - Date.parse(p.at) < 3600_000);
  const by: 'agent' | 'user' = seen ? 'agent' : 'user';
  cfg.ignore.push({
    finding: id,
    rule: f.rule,
    paths: [f.location.file],
    reason: reason.trim(),
    date: now.toISOString().slice(0, 10),
    code: f.code_hash,
    by,
    at: now.toISOString(),
  });
  fs.writeFileSync(file, JSON.stringify(cfg, null, 2) + '\n');
  if (st) {
    // The gate's safety net asks about config changes nobody confirmed. A dismissal of a finding that did not block,
    // or one the person was asked about through the gate, needs no second question.
    const wasBlocking = !!st.lastScan?.blocking.some(b => b.id === id);
    const asked = !!seen && !!st.weakenAskAt && st.weakenAskAt >= seen.at;
    if (st.digests && (!wasBlocking || asked))
      st.digests.config = createHash('sha1').update(JSON.stringify(cfg.ignore)).digest('hex');
    st.pendingDismiss = (st.pendingDismiss ?? []).filter(p => p.id !== id);
    saveState(st);
  }
  process.stdout.write(
    `recorded: ${id} (${f.rule} ${f.location.file}:${f.location.startLine}) dismissed in ${PRODUCT.configFile} (by ${by}); asked again if that code changes\n`,
  );
  process.exitCode = 0;
}
