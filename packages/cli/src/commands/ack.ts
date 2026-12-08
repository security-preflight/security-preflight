// `ack [path]`: the person confirms, in a terminal, a weakening that a git pre-push hook could not ask about.
import * as readline from 'node:readline';
import { PRODUCT } from '../../../core/src/product';
import { projectRoot } from '../gate/paths';
import { loadState, saveState } from '../gate/settings';
import type { Args } from '../args';

export async function runAck(a: Args): Promise<void> {
  const root = projectRoot(a._[1] ?? '.');
  const st = loadState(root);
  if (!st?.pendingAck) {
    process.stdout.write(`nothing to confirm for ${root}\n`);
    return;
  }
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    process.stderr.write(`${PRODUCT.cliName} ack must be run by a person in a terminal.\n`);
    process.exitCode = 2;
    return;
  }
  process.stdout.write(
    `Findings were dismissed or suppressed in ${root} without confirmation:\n${st.pendingAck.what.map(w => '- ' + w).join('\n')}\n`,
  );
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise<string>(res => rl.question('Type yes to accept these changes: ', res));
  rl.close();
  if (answer.trim().toLowerCase() !== 'yes') {
    process.stdout.write('not confirmed; pushes stay blocked\n');
    process.exitCode = 1;
    return;
  }
  st.pendingAck = null;
  st.weakenAskAt = new Date().toISOString();
  saveState(st);
  process.stdout.write('confirmed\n');
}
