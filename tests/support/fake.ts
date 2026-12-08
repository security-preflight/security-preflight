// Fake secrets generated at test time from templates, so the repository holds no secret-shaped literals.
// Each value is built from pieces; none of the pieces alone matches a secret format.

let seed = 1234567;
function rnd(): number {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return seed / 0x7fffffff;
}
function chars(n: number, set = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'): string {
  let s = '';
  for (let i = 0; i < n; i++) s += set[Math.floor(rnd() * set.length)];
  return s;
}
const hex = '0123456789abcdef';
function b64url(s: string): string {
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const FAKE: Record<string, () => string> = {
  stripe_live: () => ['sk', 'live', chars(28)].join('_'),
  stripe_webhook: () => ['wh' + 'sec', chars(32)].join('_'),
  openai: () => ['sk', 'proj', chars(24) + 'T3Blbk' + 'FJ' + chars(24)].join('-'),
  anthropic: () => ['sk', 'ant', 'api03', chars(90)].join('-'),
  aws_access: () => 'AK' + 'IA' + chars(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'),
  github: () => 'gh' + 'p_' + chars(36),
  slack: () => ['xo' + 'xb', '1234567890', chars(24)].join('-'),
  sendgrid: () => 'S' + 'G.' + chars(22) + '.' + chars(43),
  resend: () => 'r' + 'e_' + chars(9) + '_' + chars(24),
  telegram: () => '123456789' + ':A' + 'A' + chars(33),
  groq: () => 'gs' + 'k_' + chars(52),
  dburl: () => 'postgres' + '://admin:' + chars(16) + '@db.example.internal:5432/app',
  pem: () => '-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----\\n' + chars(64) + '\\n-----END RSA PRIVATE KEY-----',
  service_role: () =>
    b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' })) +
    '.' +
    b64url(JSON.stringify({ role: 'service' + '_role', iss: 'supabase', iat: 1700000000 })) +
    '.' +
    chars(43),
  generic: () => chars(12) + '9' + chars(8) + 'Zq' + chars(10),
  hex32: () => chars(32, hex),
};

export const FAKE_TYPES = Object.keys(FAKE);

/** Replace {{FAKE:type}} tokens. Returns the text and every value used. */
export function expandFakes(text: string, used: string[]): string {
  return text.replace(/\{\{FAKE:(\w+)\}\}/g, (_, t) => {
    const g = FAKE[t];
    if (!g) throw new Error('unknown fake type ' + t);
    const v = g();
    used.push(v.replace(/\\n/g, '\n'));
    return v;
  });
}
