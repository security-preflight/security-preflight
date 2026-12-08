// Secret formats, placeholders, entropy, and redaction. Used by secret rules and by every output.

export interface SecretFormat {
  type: string;
  label: string;
  re: RegExp;
  check?: (m: string) => boolean;
  hints?: string[];
}

function b64urlDecode(s: string): string {
  try {
    const pad = s.replace(/-/g, '+').replace(/_/g, '/');
    return atob(pad + '='.repeat((4 - (pad.length % 4)) % 4));
  } catch {
    return '';
  }
}

export function jwtRole(token: string): string | null {
  const parts = token.split('.');
  if (parts.length < 2) return null;
  try {
    const p = JSON.parse(b64urlDecode(parts[1]));
    return typeof p.role === 'string' ? p.role : null;
  } catch {
    return null;
  }
}

export const SECRET_FORMATS: SecretFormat[] = [
  {
    type: 'stripe_live_key',
    hints: ['_live_'],
    label: 'Stripe live secret key',
    re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g,
  },
  {
    type: 'stripe_webhook_secret',
    hints: ['whsec_'],
    label: 'Stripe webhook signing secret',
    re: /\bwhsec_[0-9a-zA-Z+/]{24,}\b/g,
  },
  {
    type: 'anthropic_key',
    hints: ['sk-ant-'],
    label: 'Anthropic API key',
    re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}\b/g,
  },
  {
    type: 'openai_key',
    hints: ['sk-'],
    label: 'OpenAI API key',
    re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}T3BlbkFJ[A-Za-z0-9_-]{16,}\b|\bsk-proj-[A-Za-z0-9_-]{40,}\b|\bsk-[A-Za-z0-9]{48}\b/g,
  },
  { type: 'aws_access_key', hints: ['AKIA', 'ASIA'], label: 'AWS access key id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    type: 'aws_secret_key',
    label: 'AWS secret access key',
    re: /(?<=aws.{0,30}(?:secret|key).{0,20}['"=:\s])[A-Za-z0-9/+=]{40}(?=['"\s]|$)/gi,
  },
  {
    type: 'github_token',
    hints: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'],
    label: 'GitHub token',
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g,
  },
  { type: 'slack_token', hints: ['xox'], label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  {
    type: 'slack_webhook',
    hints: ['hooks.slack.com'],
    label: 'Slack webhook URL',
    re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g,
  },
  { type: 'twilio_api_key', hints: ['SK'], label: 'Twilio API key', re: /\bSK[0-9a-f]{32}\b/g },
  {
    type: 'sendgrid_key',
    hints: ['SG.'],
    label: 'SendGrid API key',
    re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
  },
  { type: 'resend_key', hints: ['re_'], label: 'Resend API key', re: /\bre_[A-Za-z0-9]{8,12}_[A-Za-z0-9]{20,}\b/g },
  { type: 'telegram_bot_token', hints: [':AA'], label: 'Telegram bot token', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g },
  { type: 'groq_key', hints: ['gsk_'], label: 'Groq API key', re: /\bgsk_[A-Za-z0-9]{48,}\b/g },
  { type: 'replicate_token', hints: ['r8_'], label: 'Replicate token', re: /\br8_[A-Za-z0-9]{36,}\b/g },
  { type: 'huggingface_token', hints: ['hf_'], label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{34,}\b/g },
  { type: 'npm_token', hints: ['npm_'], label: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: 'apify_token', hints: ['apify_api_'], label: 'Apify token', re: /\bapify_api_[A-Za-z0-9]{30,}\b/g },
  { type: 'mailgun_key', hints: ['key-'], label: 'Mailgun key', re: /\bkey-[0-9a-f]{32}\b/g },
  { type: 'shopify_token', hints: ['shp'], label: 'Shopify token', re: /\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}\b/g },
  { type: 'google_api_key', hints: ['AIza'], label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  {
    type: 'private_key',
    hints: ['PRIVATE KEY'],
    label: 'Private key (PEM)',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r?\\n|\s)+[A-Za-z0-9+/=]{40}(?:[A-Za-z0-9+/=\s]|\\r|\\n)*(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)?/g,
  },
  {
    type: 'database_url',
    hints: ['://'],
    label: 'Database URL with password',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|libsql):\/\/[^:\s'"`/@]+:[^@\s'"`/]{3,}@[^\s'"`]+/g,
    check: m => {
      const pw = /:\/\/[^:]+:([^@]+)@/.exec(m)?.[1] ?? '';
      return !isPlaceholder(pw) && !/^\$|\{|%/.test(pw);
    },
  },
  {
    type: 'supabase_service_role',
    hints: ['eyJ'],
    label: 'Supabase service_role key',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    check: m => jwtRole(m) === 'service_role',
  },
];

/** Formats whose presence alone does not prove a secret (keys meant for browsers exist with the same shape). */
export const REVIEW_FORMATS = new Set(['google_api_key', 'aws_secret_key']);

const PLACEHOLDER =
  /^(x+|\*+|\.+|-+|_+|0+|1234\w*|abc\w*)$|changeme|change[_-]?me|your[_-]|my[_-]?(secret|key|token|password)|<[^>]*>|\bexample|dummy|placeholder|sample|\btest\b|testing|fake|xxx|todo|replace|insert[_-]|redacted|\$\{|\{\{|%\(|process\.env|\benv\.|import\.meta|^sk_test_|^pk_(test|live)_|^rk_test_|lorem|foobar|^secret$|^password$|^token$|^none$|^null$|^undefined$/i;

export function isPlaceholder(v: string): boolean {
  if (!v) return true;
  if (PLACEHOLDER.test(v)) return true;
  if (/^(.)\1{5,}$/.test(v)) return true;
  return false;
}

export function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let e = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}

export const SECRET_NAME =
  /(secret|token|passw(or)?d|passwd|\bpwd\b|api[_-]?key|apikey|private[_-]?key|access[_-]?key|auth[_-]?key|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|service[_-]?role|bearer|credential|_key$|^key$)/i;
export const NOT_SECRET_NAME =
  /(public|publishable|site[_-]?key|client[_-]?id|_id$|^id$|vapid[_-]?pub|_url$|endpoint|_host|_email|_name$|_mode$|_model$|header|field|label|placeholder|expires?|ttl|length|_len$|_type$|prefix|cookie[_-]?name|storage[_-]?key|cache[_-]?key|kv[_-]?key|^key[_-]?(name|prefix|path)|i18n|translation|aria|test|example|regex|pattern|format)/i;

/** Does a value look like a real secret (generic rule)? */
export function looksSecretValue(v: string): boolean {
  if (v.length < 20 || v.length > 500) return false;
  if (/\s/.test(v)) return false;
  if (isPlaceholder(v)) return false;
  if (/^https?:\/\//i.test(v) && !/:[^@/]+@/.test(v)) return false;
  if (/^[a-z]+(-[a-z]+)+$/.test(v)) return false; // kebab words
  if (/^[\w.-]+\.(js|ts|json|png|jpg|svg|html|css|md)$/i.test(v)) return false;
  if (/^[A-Z_]+$/.test(v)) return false; // CONSTANT_NAME
  if (/^\/|^\.\/|^[a-z]:\\|\//i.test(v) && !/[+=]/.test(v)) return false; // paths
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return false; // uuid ids
  if (/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) return false; // email address
  if (/^[\w.-]+(:[\w.-]+){1,}$/.test(v) && !/:[^:]{20,}$/.test(v)) return false; // storage key names like prices:since:v2
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(v)).length;
  if (classes < 2) return false;
  return entropy(v) >= 3.5;
}

export interface SecretMatch {
  type: string;
  label: string;
  start: number;
  end: number;
  value: string;
  review: boolean;
}

export function findSecretFormats(text: string): SecretMatch[] {
  const out: SecretMatch[] = [];
  for (const f of SECRET_FORMATS) {
    if (f.hints && !f.hints.some(h => text.includes(h))) continue;
    f.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    let guard = 0;
    while ((m = f.re.exec(text)) && guard++ < 500) {
      const v = m[0];
      if (f.check && !f.check(v)) continue;
      if (isPlaceholder(v) || /x{6,}|X{6,}|0{8,}|\*{4,}/.test(v)) continue;
      out.push({
        type: f.type,
        label: f.label,
        start: m.index,
        end: m.index + v.length,
        value: v,
        review: REVIEW_FORMATS.has(f.type),
      });
    }
  }
  return out;
}

const GENERIC_ASSIGN = /(["']?)([A-Za-z_][\w.-]{0,60})\1\s*(?:=|:|=>)\s*(["'`])([^"'`\s]{20,500})\3/g;

export interface GenericMatch {
  name: string;
  value: string;
  start: number;
  end: number;
}

// Anchored on a secret-like word so the scan stays linear on large files.
const KEYWORD_ASSIGN =
  /(?:secret|token|passw|passwd|pwd|api[_-]?key|apikey|private[_-]?key|access[_-]?key|auth[_-]?key|signing|service[_-]?role|bearer|credential|key)[\w.-]{0,40}["']?\s*(?:=|:|=>)\s*(["'`])([^"'`\s]{20,500})\1/gi;

export function findGenericSecrets(text: string): GenericMatch[] {
  const out: GenericMatch[] = [];
  KEYWORD_ASSIGN.lastIndex = 0;
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = KEYWORD_ASSIGN.exec(text)) && guard++ < 5000) {
    // the full name: walk back from the keyword to the start of the identifier
    let s = m.index;
    while (s > 0 && /[\w.-]/.test(text[s - 1]) && m.index - s < 60) s--;
    const name = text.slice(s, m.index) + /^[\w.-]+/.exec(text.slice(m.index))![0];
    const value = m[2];
    const short = name.split('.').pop()!;
    if (!SECRET_NAME.test(short) || NOT_SECRET_NAME.test(short)) continue;
    if (!looksSecretValue(value)) continue;
    const start = m.index + m[0].lastIndexOf(value);
    out.push({ name: short, value, start, end: start + value.length });
  }
  return out;
}

/** Replace every secret-looking value in a string. Used on all output. */
export function redact(s: string): string {
  if (!s) return s;
  let out = s;
  for (const f of SECRET_FORMATS) {
    f.re.lastIndex = 0;
    out = out.replace(f.re, v => (f.check && !f.check(v) ? v : `[REDACTED:${f.type}]`));
  }
  out = out.replace(GENERIC_ASSIGN, (all, q, name, q2, value) => {
    const short = String(name).split('.').pop()!;
    if (SECRET_NAME.test(short) && !NOT_SECRET_NAME.test(short) && looksSecretValue(value))
      return all.replace(value, '[REDACTED:generic]');
    return all;
  });
  // any JWT-shaped token
  out = out.replace(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED:jwt]');
  return out;
}
