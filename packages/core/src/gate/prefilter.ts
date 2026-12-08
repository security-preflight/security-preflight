// A cheap test the hook entry runs before loading the gate: can this command produce any action at all? It is a
// superset of what the classifier reacts to (every executable name it dispatches on, in any case, with any extension,
// plus the names of files and variables whose change weakens the gate), so "false" is always safe; "true" only means
// the classifier runs. Tested against the classifier corpus.
import SHIP from './data/ship-commands.json';
import { PRODUCT } from '../product';

const NAMES = new Set<string>([
  ...(SHIP as { commands: Array<{ bin: string[] }> }).commands.flatMap(c => c.bin),
  'npm',
  'pnpm',
  'pnpx',
  'yarn',
  'yarnpkg',
  'bun',
  'bunx',
  'deno',
  'npx',
  'pip',
  'pip3',
  'python',
  'python3',
  'py',
  'uv',
  'uvx',
  'poetry',
  'pdm',
  'pipx',
  'git',
  'curl',
  'wget',
  'iwr',
  'irm',
  'iex',
  'invoke-webrequest',
  'invoke-restmethod',
  'invoke-expression',
  'fetch',
  'http',
  'aria2c',
  'powershell',
  'pwsh',
  'cmd',
  PRODUCT.cliName,
  PRODUCT.shortCliName,
]);

/** Substrings that name what weakens the gate: our variables, harness settings, git hooks. */
const NEEDLES = [
  PRODUCT.name,
  PRODUCT.name.replace(/-/g, '_'),
  '.claude',
  '.cursor',
  'hooks.json',
  'settings.json',
  'settings.local.json',
];
const GIT_DIR = /(^|[\s/\\'"=])\.git([\s/\\'"]|$)/;

/** `extra`: more substrings (lower case) that make a command worth reading, such as the paths of our data and config folders. */
export function mightMatter(command: string, extra: string[] = []): boolean {
  if (typeof command !== 'string' || !command) return false;
  const lower = command.length > 1024 * 1024 ? command.slice(0, 1024 * 1024).toLowerCase() : command.toLowerCase();
  if (NEEDLES.some(n => lower.includes(n)) || GIT_DIR.test(lower)) return true;
  if (extra.some(n => n && lower.includes(n))) return true;
  const re = /[a-z0-9_][a-z0-9._-]*/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(lower))) {
    const w = m[0].replace(/\.(cmd|exe|bat|ps1|com)$/, '');
    if (NAMES.has(w) || /^(pip3|python3)\.\d+$/.test(w)) return true;
  }
  return false;
}
