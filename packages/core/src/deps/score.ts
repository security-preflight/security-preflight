// CVSS v3.x base score from a vector string (FIRST specification, section 7), and loose version ordering.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** Base score of a CVSS:3.0 or CVSS:3.1 vector, or null when the vector is not v3 or is malformed. */
export function cvss3Score(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    m[k] = v;
  }
  const av = (W.AV as any)[m.AV],
    ac = (W.AC as any)[m.AC],
    ui = (W.UI as any)[m.UI];
  const c = (W.CIA as any)[m.C],
    i = (W.CIA as any)[m.I],
    a = (W.CIA as any)[m.A];
  const s = m.S;
  if ([av, ac, ui, c, i, a].some(x => x === undefined) || (s !== 'U' && s !== 'C')) return null;
  const pr =
    m.PR === 'N'
      ? 0.85
      : m.PR === 'L'
        ? s === 'C'
          ? 0.68
          : 0.62
        : m.PR === 'H'
          ? s === 'C'
            ? 0.5
            : 0.27
          : undefined;
  if (pr === undefined) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = s === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const expl = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return s === 'U' ? roundUp(Math.min(impact + expl, 10)) : roundUp(Math.min(1.08 * (impact + expl), 10));
}

/** GitHub-style severity labels as scores, used when no v3 vector is present (v4-only advisories). */
export function labelScore(label: unknown): number | null {
  switch (String(label ?? '').toUpperCase()) {
    case 'CRITICAL':
      return 9.0;
    case 'HIGH':
      return 7.0;
    case 'MODERATE':
    case 'MEDIUM':
      return 5.0;
    case 'LOW':
      return 3.0;
    default:
      return null;
  }
}

/** Loose ordering for semver and PEP 440 release strings: numeric parts compared as numbers, pre-releases first. */
export function compareVersions(a: string, b: string): number {
  const norm = (v: string) => v.trim().replace(/^v/i, '').replace(/\+.*$/, '');
  const split = (v: string) => {
    const m = /^([\d.]+)(.*)$/.exec(norm(v));
    return {
      nums: (m ? m[1] : '0').split('.').filter(Boolean).map(Number),
      pre: m ? m[2].replace(/^[-.]/, '') : norm(v),
    };
  };
  const x = split(a),
    y = split(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  // a release (no suffix) sorts after its pre-releases; post releases (.post1) sort after
  const rank = (p: string) => (!p ? 1 : /^post|^-?\d/.test(p) ? 2 : 0);
  const r = rank(x.pre) - rank(y.pre);
  if (r) return r < 0 ? -1 : 1;
  return x.pre < y.pre ? -1 : x.pre > y.pre ? 1 : 0;
}
