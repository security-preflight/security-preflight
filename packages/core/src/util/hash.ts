/** FNV-1a 32-bit twice with different seeds, as base36. Deterministic, no crypto dependency. */
export function stableHash(s: string, len = 6): string {
  let h1 = 0x811c9dc5,
    h2 = 0x01000193 ^ 0x5bd1e995;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= c;
    h2 = Math.imul(h2, 0x5bd1e995) >>> 0;
    h2 ^= h2 >>> 15;
  }
  const n = (h1.toString(36) + (h2 >>> 0).toString(36)).padStart(len, '0');
  return n.slice(0, len);
}

export function normaliseAnchor(s: string): string {
  return s.replace(/\s+/g, '').slice(0, 400);
}
