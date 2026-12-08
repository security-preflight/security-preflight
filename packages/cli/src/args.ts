// Tiny argument parser: positional args, --flag, --flag value, --flag=value.
export interface Args {
  _: string[];
  flags: Record<string, string | boolean>;
}

const BOOLEAN = new Set([
  'json',
  'strict',
  'no-network',
  'no-cache',
  'changed',
  'help',
  'experimental',
  'version',
  'all',
  'yes',
  'dry-run',
  'purge',
  'git-hooks',
  'agents-md',
  'record',
  'actions',
  'no-self-test',
  'no-first-scan',
]);

export function parseArgs(argv: string[]): Args {
  const out: Args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      out._.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) {
        out.flags[a.slice(2, eq)] = a.slice(eq + 1);
        continue;
      }
      const name = a.slice(2);
      const next = argv[i + 1];
      if (BOOLEAN.has(name) || next === undefined || next.startsWith('--')) out.flags[name] = true;
      else {
        out.flags[name] = next;
        i++;
      }
    } else if (a === '-h') out.flags.help = true;
    else out._.push(a);
  }
  return out;
}

export function str(a: Args, name: string): string | undefined {
  const v = a.flags[name];
  return typeof v === 'string' ? v : undefined;
}
