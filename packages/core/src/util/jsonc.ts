// JSON with comments and trailing commas (Wrangler, tsconfig, our config). Kept tiny: the hook entry imports it.
export function stripJsonc(src: string): string {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < n && src[j] !== '"') {
        if (src[j] === '\\') j++;
        j++;
      }
      out += src.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '/') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      out += ' '.repeat(j - i);
      i = j;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      let j = i + 2;
      while (j < n && !(src[j] === '*' && src[j + 1] === '/')) j++;
      const chunk = src.slice(i, Math.min(n, j + 2));
      out += chunk.replace(/[^\n]/g, ' ');
      i = j + 2;
      continue;
    }
    out += ch;
    i++;
  }
  // trailing commas
  return out.replace(/,(\s*[}\]])/g, ' $1');
}
