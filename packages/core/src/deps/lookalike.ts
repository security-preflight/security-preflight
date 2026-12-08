// Look-alike names (DEP005) and the closest real package for a name that does not exist (DEP001, DEP010).
import popular from './data/popular.json';
import knownTools from './data/known-tools.json';
import type { Ecosystem } from './types';

/** Names popular enough to be judged by themselves (the vendored top 10 000). */
const POPULAR: Record<Ecosystem, string[]> = { npm: (popular as any).npm, pypi: (popular as any).pypi };
const RANK: Record<Ecosystem, Map<string, number>> = {
  npm: new Map(POPULAR.npm.map((n, i) => [n, i])),
  pypi: new Map(POPULAR.pypi.map((n, i) => [n, i])),
};
/** Originals worth imitating: the top 3 000. */
const ORIGINALS = 3000;

export function popularRank(eco: Ecosystem, name: string): number | null {
  return RANK[eco].get(name) ?? null;
}

/** Damerau-Levenshtein distance (optimal string alignment), stopping early above max. */
// three reused rows instead of a matrix per call: the closest-name search runs this against 10 000 names in the hook
let rowA = new Int32Array(256),
  rowB = new Int32Array(256),
  rowC = new Int32Array(256);
export function editDistance(a: string, b: string, max = 3): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const n = b.length;
  if (rowA.length < n + 1) {
    rowA = new Int32Array(n + 1);
    rowB = new Int32Array(n + 1);
    rowC = new Int32Array(n + 1);
  }
  let prev2 = rowA,
    prev = rowB,
    cur = rowC;
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    cur[0] = i;
    let rowMin = Infinity;
    const ai = a.charCodeAt(i - 1);
    for (let j = 1; j <= n; j++) {
      const cost = ai === b.charCodeAt(j - 1) ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && ai === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === b.charCodeAt(j - 1))
        v = Math.min(v, prev2[j - 2] + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    const t = prev2;
    prev2 = prev;
    prev = cur;
    cur = t;
  }
  return prev[n];
}

function how(a: string, b: string): string | null {
  if (a === b) return null;
  const strip = (s: string) => s.replace(/[-_.]/g, '');
  if (b.length >= 4 && strip(a) === strip(b)) return 'the same name with different separators';
  const sa = /^@([^/]+)\/(.+)$/.exec(a),
    sb = /^@([^/]+)\/(.+)$/.exec(b);
  if (sa && sb && sa[2] === sb[2] && sa[1] !== sb[1] && editDistance(sa[1], sb[1], 1) === 1 && sb[1].length >= 4)
    return `a one-letter change in the scope (@${sb[1]})`;
  if (b.length < 5) return null;
  if (editDistance(a, b, 1) !== 1) return null;
  if (a.length === b.length + 1 && /(.)\1/.test(a) && a.replace(/(.)\1/g, '$1') === b.replace(/(.)\1/g, '$1'))
    return 'a doubled letter';
  if (a.length === b.length) {
    const diff = [...a].map((c, i) => (c === b[i] ? -1 : i)).filter(i => i >= 0);
    if (diff.length === 2 && diff[1] === diff[0] + 1) return 'two swapped letters';
    return 'one letter changed';
  }
  return a.length > b.length ? 'one letter added' : 'one letter missing';
}

/** The popular package this name imitates, if any. Popular names are never look-alikes themselves. */
export function lookalikeOf(eco: Ecosystem, name: string): { original: string; how: string; rank: number } | null {
  if (RANK[eco].has(name)) return null;
  const list = POPULAR[eco];
  for (let i = 0; i < Math.min(ORIGINALS, list.length); i++) {
    const h = how(name, list[i]);
    if (h) return { original: list[i], how: h, rank: i + 1 };
  }
  return null;
}

/** Closest popular name within two edits, most popular first: a suggestion for a name that does not exist. */
export function closestReal(eco: Ecosystem, name: string): string | null {
  let best: string | null = null,
    bestD = 3;
  for (const p of POPULAR[eco]) {
    if (Math.abs(p.length - name.length) > 2) continue;
    const d = editDistance(name, p, 2);
    if (d < bestD || (d === bestD && best === null)) {
      best = p;
      bestD = d;
      if (d === 1) break;
    }
  }
  return bestD <= 2 ? best : null;
}

export interface KnownTool {
  name: string;
  project: string;
  home: string;
  notOn: Ecosystem[];
}
const TOOLS: KnownTool[] = (knownTools as any).tools;

/** The well-known tool this registry name is mistaken for (DEP011). */
export function knownToolFor(eco: Ecosystem, name: string): KnownTool | null {
  return TOOLS.find(t => t.name === name && t.notOn.includes(eco)) ?? null;
}
