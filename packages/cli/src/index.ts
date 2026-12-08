// CLI entry. Sets process.exitCode; never calls process.exit() (it can crash Node on Windows after fetch).
import { PRODUCT } from '../../core/src/product';
import { parseArgs } from './args';
import { runScan } from './commands/scan';
import { runMap } from './commands/map';
import { runRules, runExplain } from './commands/rules';
import { runResolve } from './commands/resolve';
import { runPackages } from './commands/packages';
import { runGateCommand } from './commands/gate';
import { runAck } from './commands/ack';
import { runInit, runDoctor, runUninstall } from './commands/setup';
import { hookMain } from './hook/main';
import { closeNetwork } from './net';

const HELP = `${PRODUCT.displayName} ${PRODUCT.version}: security checks for apps built by AI coding agents.

Scan and check
  ${PRODUCT.cliName} scan [path]                  Scan code, config and dependencies; prints a verdict (GO, REVIEW, NO-GO)
      --format text|json|md|sarif            output format (JSON when stdout is not a terminal; --json is short for json)
      --fail-on <severity>                   lowest severity that makes the verdict NO-GO (default high)
      --strict                               exit 1 on REVIEW as well
      --only <rule or finding ids>           report only these, comma-separated
      --project <dir>                        judge one deploy unit plus repository-wide findings
      --changed                              report findings only in files changed since the last commit or not yet tracked
      --baseline [write|<file>]              write the current findings as the baseline, or compare with a baseline file
      --experimental                         also run the experimental rules
      --surface full                         list every route in the surface section
      --no-network                           skip the registry and advisory lookups
      --no-cache                             do not read or write the parse cache
      --output <file>                        write the report to a file
  ${PRODUCT.cliName} packages <spec...>           Check packages before installing: npm:left-pad@1.3.0 pypi:requests left-pad
      --manifest <file>                      check the dependencies of a package.json, requirements.txt or pyproject.toml
      --json                                 machine-readable result (schema schemas/packages.v1.json)
      --strict                               exit 1 on caution or unknown as well as on block
      --no-cache                             do not use the response cache
  ${PRODUCT.cliName} map [path]                   Who can do what, observed from the code
      --json                                 machine-readable result
  ${PRODUCT.cliName} rules                        List the rules
      --json                                 machine-readable list (with what each rule reports)
  ${PRODUCT.cliName} explain <RULE>               One rule's page
      --json                                 machine-readable page; "reports" is confirmed, review or both
  ${PRODUCT.cliName} resolve <id> [path]          Record a reviewed dismissal; it lapses when that code changes
      --dismiss "<reason>"                   what makes the finding safe (at least 20 characters for a blocking review)

The gate (hooks that run before an agent's shell commands and file writes, and at session start)
  ${PRODUCT.cliName} init                         Show the hooks it would install, ask, then install them
      --agent claude|cursor|auto             which harness (auto: Claude Code when it is found; Cursor is experimental)
      --scope user|project                   every project on this machine (default), or this project only
      --git-hooks                            also install git pre-commit and pre-push hooks
      --agents-md                            also add a short section to AGENTS.md
      --no-first-scan                        skip the first check that records the project's baseline
      --dry-run                              show the plan, change nothing
      --yes                                  apply without asking (needed when there is no terminal)
      --json                                 print the plan as JSON
  ${PRODUCT.cliName} doctor                       Check the installed hooks, their runtime and a self-test through each
      --json                                 machine-readable result
      --no-self-test                         skip the self-test
  ${PRODUCT.cliName} uninstall                    Remove exactly what init added, after asking
      --scope user|project|all               which installs to remove (default all)
      --purge                                also remove state, the copied runtime and backups
      --dry-run                              show what would be removed, change nothing
      --yes                                  remove without asking (needed when there is no terminal)
  ${PRODUCT.cliName} gate "<command>"             What the gate would answer, without running the command
      --cwd <dir>                            the folder the command would run in
      --dialect posix|powershell|cmd         the shell syntax (default posix)
      --json                                 print the decision object (schema schemas/gate.v1.json)
      --record                               update the gate's state as the hook would
      --actions                              print what the classifier read from the command
  ${PRODUCT.cliName} hook <claude|cursor|generic|git> [event]   The hook itself: reads the harness's JSON on stdin
  ${PRODUCT.cliName} ack [path]                   Approve, in a terminal, a dismissal a git pre-push hook could not ask about

Exit codes: scan 0 GO or REVIEW, 1 NO-GO (or REVIEW with --strict), 2 error. packages 1 on block. gate: 0 pass or note, 2 deny, 3 ask.
Network: only package names and versions go to npm, PyPI, OSV and deps.dev. --no-network (scan) or SECURITY_PREFLIGHT_OFFLINE=1 turns that off.
Config: ${PRODUCT.configFile} · inline ignore: ${PRODUCT.ignoreComment} <RULE>: <reason> · baseline: ${PRODUCT.baselineFile}
Short alias: ${PRODUCT.shortCliName}. Site: ${PRODUCT.homepage}`;

async function main(): Promise<void> {
  const a = parseArgs(process.argv.slice(2));
  const cmd = a._[0];
  if (a.flags.version) {
    process.stdout.write(PRODUCT.version + '\n');
    return;
  }
  if (!cmd || a.flags.help || cmd === 'help') {
    process.stdout.write(HELP + '\n');
    return;
  }
  try {
    switch (cmd) {
      case 'scan':
        return await runScan(a);
      case 'packages':
        return await runPackages(a);
      case 'map':
        return runMap(a);
      case 'rules':
        return runRules(a);
      case 'explain':
        return runExplain(a);
      case 'resolve':
        return await runResolve(a);
      case 'gate':
        return await runGateCommand(a);
      case 'hook': {
        const r = await hookMain(process.argv.slice(3));
        if (r.stdout) process.stdout.write(r.stdout + '\n');
        if (r.stderr) process.stderr.write(r.stderr);
        process.exitCode = r.exitCode;
        return;
      }
      case 'init':
        return await runInit(a);
      case 'doctor':
        return await runDoctor(a);
      case 'uninstall':
        return await runUninstall(a);
      case 'ack':
        return await runAck(a);
      default:
        process.stderr.write(`unknown command: ${cmd}\n\n${HELP}\n`);
        process.exitCode = 2;
    }
  } catch (e: any) {
    process.stderr.write(
      `${PRODUCT.cliName}: internal error: ${String(e?.stack || e)
        .split('\n')
        .slice(0, 4)
        .join('\n')}\n`,
    );
    process.exitCode = 2;
  } finally {
    // aborted or idle registry sockets must not keep the process alive (no process.exit() on this platform)
    closeNetwork();
  }
}

void main();
