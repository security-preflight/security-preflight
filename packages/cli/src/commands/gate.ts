// `gate "<command>"`: what the gate would say about a command (people, agents, tests). No state changes unless --record.
import { PRODUCT } from '../../../core/src/product';
import { classify } from '../../../core/src/gate/classify';
import type { Dialect } from '../../../core/src/gate/types';
import { runEvent } from '../gate/run';
import { canonicalPath } from '../gate/paths';
import { type Args, str } from '../args';

export async function runGateCommand(a: Args): Promise<void> {
  const command = a._.slice(1).join(' ');
  if (!command.trim()) {
    process.stderr.write(
      `usage: ${PRODUCT.cliName} gate "<command>" [--cwd <dir>] [--dialect posix|powershell|cmd] [--json] [--record] [--actions]\n`,
    );
    process.exitCode = 2;
    return;
  }
  const cwd = canonicalPath(str(a, 'cwd') ?? '.');
  const dv = str(a, 'dialect');
  const dialect: Dialect | undefined = dv === 'powershell' || dv === 'cmd' || dv === 'posix' ? dv : undefined;
  if (a.flags.actions) {
    process.stdout.write(JSON.stringify(classify(command, { cwd, dialect, readFile: () => null }), null, 2) + '\n');
    return;
  }
  const d = await runEvent({ event: 'before_shell', command, cwd, dialect }, { record: !!a.flags.record });
  if (a.flags.json || !process.stdout.isTTY) process.stdout.write(JSON.stringify(d, null, 2) + '\n');
  else {
    const lines = [
      `${d.decision.toUpperCase()} (${d.gate} gate${d.incomplete ? `, incomplete: ${d.incomplete}` : ''}, ${d.ms} ms)`,
    ];
    if (d.agent_message) lines.push('', 'Agent reads:', d.agent_message);
    if (d.user_message) lines.push('', 'Person sees:', d.user_message);
    if (d.decision === 'pass') lines.push('No output: the command runs as usual.');
    process.stdout.write(lines.join('\n') + '\n');
  }
  process.exitCode = d.decision === 'deny' ? 2 : d.decision === 'ask' ? 3 : 0;
}
