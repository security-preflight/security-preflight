// Effects of code: database writes, storage writes, paid APIs, messages.
import type { ScanContext } from '../context';
import type { CallSite, Expr, FileModel } from '../code/model';
import { callsIn, resolveFnByName, visibleVars, type FnRef } from './resolve';
import type { CodeRef } from './types';

export const AI_HOSTS: Array<[RegExp, string]> = [
  [/api\.openai\.com/, 'openai'],
  [/api\.anthropic\.com/, 'anthropic'],
  [/generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com/, 'google'],
  [/api\.groq\.com/, 'groq'],
  [/api\.deepseek\.com/, 'deepseek'],
  [/api\.mistral\.ai/, 'mistral'],
  [/gateway\.ai\.cloudflare\.com/, 'ai-gateway'],
  [/api\.cloudflare\.com\/client\/v4\/accounts\/[^'"`]*\/ai\//, 'workers-ai'],
  [/(^|\/\/|\.)fal\.(run|ai)/, 'fal'],
  [/api\.elevenlabs\.io/, 'elevenlabs'],
  [/api\.replicate\.com/, 'replicate'],
  [/openrouter\.ai/, 'openrouter'],
  [/api\.together\.xyz/, 'together'],
  [/api\.moonshot\.|api\.kimi\./, 'moonshot'],
  [/api\.x\.ai/, 'xai'],
  [/api\.cohere\.(ai|com)/, 'cohere'],
  [/api\.perplexity\.ai/, 'perplexity'],
  [/api\.fireworks\.ai/, 'fireworks'],
];
export const AUTOMATION_HOSTS: Array<[RegExp, string]> = [
  [/api\.apify\.com/, 'apify'],
  [/api\.scrapingbee\.com/, 'scrapingbee'],
  [/api\.zenrows\.com/, 'zenrows'],
  [/brightdata\.com/, 'brightdata'],
  [/serpapi\.com/, 'serpapi'],
  [/api\.firecrawl\.dev/, 'firecrawl'],
  [/api\.browserless\.io/, 'browserless'],
  [/api\.scraperapi\.com/, 'scraperapi'],
  [/api\.runwayml\.com/, 'runway'],
  [/api\.lumalabs\.ai/, 'luma'],
  [/api\.ideogram\.ai/, 'ideogram'],
  [/api\.stability\.ai/, 'stability'],
];
export const EMAIL_HOSTS: Array<[RegExp, string]> = [
  [/api\.resend\.com/, 'resend'],
  [/api\.sendgrid\.com/, 'sendgrid'],
  [/api\.mailgun\.net|api\.eu\.mailgun\.net/, 'mailgun'],
  [/api\.postmarkapp\.com/, 'postmark'],
  [/email\.[a-z0-9-]+\.amazonaws\.com/, 'ses'],
  [/api\.mailchannels\.net/, 'mailchannels'],
  [/api\.brevo\.com|api\.sendinblue\.com/, 'brevo'],
  [/api\.zeptomail\./, 'zeptomail'],
];
export const SMS_HOSTS: Array<[RegExp, string]> = [
  [/api\.twilio\.com/, 'twilio'],
  [/rest\.nexmo\.com|api\.nexmo\.com|api\.vonage\.com/, 'vonage'],
  [/graph\.facebook\.com\/[^'"`]*messages/, 'whatsapp-cloud'],
  [/wasenderapi\.com/, 'wasender'],
  [/whatchimp/, 'whatchimp'],
  [/api\.telegram\.org\/bot[^'"`]*\/send/, 'telegram'],
  [/api\.ultramsg\.com/, 'ultramsg'],
];

export interface EffectHit {
  effect: string;
  file: string;
  line: number;
}

/** Best-effort static string a fetch target evaluates to (follows one variable hop). */
export function stringOf(model: FileModel, e: Expr | undefined, fnId: number, depth = 0): string {
  if (!e || depth > 3) return '';
  if (e.k === 'str' || e.k === 'tpl') return e.value ?? '';
  if (e.k === 'bin' && e.op === '+') return (e.parts ?? []).map(p => stringOf(model, p, fnId, depth + 1)).join('');
  if (e.k === 'id' && e.name) {
    const vs = visibleVars(model, e.name, fnId).filter(v => v.init);
    for (const v of vs) {
      const s = stringOf(model, v.init!, v.fnId, depth + 1);
      if (s) return s;
    }
    return e.name;
  }
  if (e.k === 'new' && e.name === 'URL') return (e.parts ?? []).map(p => stringOf(model, p, fnId, depth + 1)).join(' ');
  if (e.k === 'call' && (e.name === 'Request' || e.name?.endsWith('.replace')))
    return stringOf(model, e.parts?.[0], fnId, depth + 1);
  return e.text;
}

const REQ_SOURCE =
  /\b(c|ctx|context)\.req\.(param|query|queries|header|json|parseBody|formData|text|arrayBuffer|valid|raw)\b|\b(req|request|rq)\.(json|formData|text|headers\.get|url|body)\b|\bsearchParams\.get\b|\bc\.req\.url\b/;

/** Is the expression derived from request input inside its function (one function, simple dataflow)? */
export function isTainted(
  model: FileModel,
  e: Expr | undefined,
  fnId: number,
  depth = 0,
  seen = new Set<string>(),
): boolean {
  if (!e || depth > 6) return false;
  if (REQ_SOURCE.test(e.text)) return true;
  for (const id of e.ids) {
    if (seen.has(id)) continue;
    seen.add(id);
    const vs = visibleVars(model, id, fnId);
    for (const v of vs) {
      if (v.kind === 'param') {
        continue;
      }
      if (v.init && v.start < e.start + 1e9 && isTainted(model, v.init, v.fnId, depth + 1, seen)) return true;
    }
  }
  return false;
}

export function sqlOf(model: FileModel, call: CallSite): string {
  return stringOf(model, call.args[0], call.fnId);
}

function hostMatch(url: string, table: Array<[RegExp, string]>): string | null {
  for (const [re, name] of table) if (re.test(url)) return name;
  return null;
}

export interface BindingNames {
  d1: Set<string>;
  kv: Set<string>;
  r2: Set<string>;
  ai: Set<string>;
  email: Set<string>;
  browser: Set<string>;
  dobj: Set<string>;
}

export function bindingNames(ctx: ScanContext, file: string): BindingNames {
  const p = ctx.projectOf(file);
  const b: BindingNames = {
    d1: new Set(),
    kv: new Set(),
    r2: new Set(),
    ai: new Set(),
    email: new Set(),
    browser: new Set(),
    dobj: new Set(),
  };
  for (const x of p.wrangler?.bindings ?? []) {
    if (x.type === 'd1') b.d1.add(x.binding);
    if (x.type === 'kv') b.kv.add(x.binding);
    if (x.type === 'r2') b.r2.add(x.binding);
    if (x.type === 'ai') b.ai.add(x.binding);
    if (x.type === 'send_email') b.email.add(x.binding);
    if (x.type === 'browser') b.browser.add(x.binding);
    if (x.type === 'durable_object') b.dobj.add(x.binding);
  }
  return b;
}

/** Classify one call into effects. */
export function callEffects(ctx: ScanContext, model: FileModel, call: CallSite, b: BindingNames): string[] {
  const out: string[] = [];
  const c = call.callee;
  const segs = c.replace(/\(\)/g, '').split('.');
  const last = segs[segs.length - 1];
  const recv = segs[segs.length - 2] ?? '';
  if (
    last === 'prepare' ||
    last === 'exec' ||
    /\$(query|execute)Raw(Unsafe)?$/.test(last) ||
    (last === 'query' && /db|sql|pool|client|pg|conn/i.test(recv))
  ) {
    const sql = sqlOf(model, call).trim();
    if (
      /^\s*(insert|update|delete|replace|create|drop|alter|upsert)\b/i.test(sql) ||
      /\b(insert\s+into|update\s+\w+\s+set|delete\s+from)\b/i.test(sql)
    )
      out.push('db_write');
    else if (/^\s*(select|with|pragma)\b/i.test(sql)) out.push('db_read');
    else if (last === 'exec') out.push('db_write');
    else if (last === 'prepare' || last.startsWith('$')) out.push('db_read');
  }
  if (last === 'batch' && (b.d1.has(recv) || /db/i.test(recv))) out.push('db_write');
  if ((last === 'put' || last === 'delete') && segs.length >= 2) {
    if (b.r2.has(recv) || (!b.kv.has(recv) && /bucket|r2|media|uploads?|files?|images?|storage/i.test(recv)))
      out.push('r2_write');
    else if (b.kv.has(recv) || /kv|cache|store|sessions?/i.test(recv)) out.push('kv_write');
  }
  if (last === 'run' && (b.ai.has(recv) || recv === 'AI')) out.push('paid_api:workers-ai');
  if (
    /(chat\.completions|responses|completions|embeddings|images|audio\.speech|audio\.transcriptions)\.create$/.test(
      c.replace(/\(\)/g, ''),
    ) ||
    (/^(openai|client|oai)\./i.test(c) && last === 'create')
  )
    out.push('paid_api:openai');
  if (/messages\.(create|stream)$/.test(c.replace(/\(\)/g, '')) && /anthropic|claude/i.test(c + call.text))
    out.push('paid_api:anthropic');
  if (/generateContent(Stream)?$|^genai\.|getGenerativeModel$/.test(last)) out.push('paid_api:google');
  if (/^(generateText|streamText|generateObject|streamObject|embed)$/.test(c)) out.push('paid_api:ai-sdk');
  if (last === 'send' && b.email.has(recv)) out.push('email');
  if (/(^|\.)emails\.send$/.test(c) || /^(sendgrid|sgMail|mailgun|postmark|transporter)\.send(Mail|Email)?$/i.test(c))
    out.push('email');
  if (/messages\.create$/.test(c) && /twilio/i.test(c)) out.push('sms');
  if (b.browser.size && /launch$/.test(c) && /puppeteer|playwright/i.test(c)) out.push('paid_api:browser-rendering');
  if (c === 'fetch' || (last === 'fetch' && /^(globalThis|self|window)$/.test(recv))) {
    const url = stringOf(model, call.args[0], call.fnId);
    let h: string | null;
    if ((h = hostMatch(url, AI_HOSTS))) out.push('paid_api:' + h);
    else if ((h = hostMatch(url, AUTOMATION_HOSTS))) out.push('paid_api:' + h);
    else if ((h = hostMatch(url, EMAIL_HOSTS))) out.push('email');
    else if ((h = hostMatch(url, SMS_HOSTS))) out.push('sms');
    // new URL('/fixed/path', request.url) stays on our own origin
    if (
      call.args[0] &&
      call.args[0].k !== 'str' &&
      !/^new URL\(\s*['"`]\//.test(call.args[0].text) &&
      isTainted(model, call.args[0], call.fnId)
    )
      out.push('fetch_caller_url');
  }
  if (/^(c\.json|Response\.json|json|c\.text|JSON\.stringify)$/.test(c)) {
    const a = call.args[0];
    if (
      a &&
      (/^(c\.)?env$|^process\.env$|^context\.env$/.test(a.text.trim()) ||
        (a.k === 'obj' &&
          a.parts?.some((p, i) => a.keys?.[i] === '...' && /^(c\.)?env$|^process\.env$/.test(p.text.trim()))))
    )
      out.push('env_exposure');
  }
  return out;
}

const fnEffectMemo = new WeakMap<FileModel, Map<number, EffectHit[]>>();

/** Effects inside a range of a file, following calls to local and imported helpers. */
export function effectsIn(
  ctx: ScanContext,
  file: string,
  start: number,
  end: number,
  depth = 0,
  visiting = new Set<string>(),
  refs?: CodeRef[],
): EffectHit[] {
  const model = ctx.model(file);
  if (!model) return [];
  const b = bindingNames(ctx, file);
  const out: EffectHit[] = [];
  for (const call of callsIn(model, start, end)) {
    for (const e of callEffects(ctx, model, call, b)) out.push({ effect: e, file, line: call.line });
    if (depth >= 3) continue;
    const name = call.callee.replace(/\(\)$/, '');
    if (!/^[A-Za-z_$][\w$]*$/.test(name) || BUILTIN_CALLS.has(name)) continue;
    const f = resolveFnByName(ctx, file, name, call.fnId);
    if (!f) continue;
    if (f.fn.start <= call.start && call.end <= f.fn.end) continue; // recursion into itself
    out.push(...fnEffects(ctx, f, depth + 1, visiting, refs));
  }
  return out;
}

export function fnEffects(
  ctx: ScanContext,
  f: FnRef,
  depth: number,
  visiting: Set<string>,
  refs?: CodeRef[],
): EffectHit[] {
  const key = f.file + '#' + f.fn.id;
  refs?.push({ file: f.file, fnId: f.fn.id, start: f.fn.start, end: f.fn.end, line: f.fn.line });
  if (visiting.has(key)) return [];
  let memo = fnEffectMemo.get(f.model);
  if (!memo) {
    memo = new Map();
    fnEffectMemo.set(f.model, memo);
  }
  if (memo.has(f.fn.id) && !refs) return memo.get(f.fn.id)!;
  visiting.add(key);
  const r = effectsIn(ctx, f.file, f.fn.start, f.fn.end, depth, visiting, refs);
  visiting.delete(key);
  memo.set(f.fn.id, r);
  return r;
}

export const BUILTIN_CALLS = new Set([
  'fetch',
  'parseInt',
  'parseFloat',
  'String',
  'Number',
  'Boolean',
  'JSON',
  'console',
  'setTimeout',
  'encodeURIComponent',
  'decodeURIComponent',
  'atob',
  'btoa',
  'json',
  'require',
  'Date',
  'Array',
  'Object',
  'Promise',
  'Math',
  'Error',
  'Response',
  'Request',
  'URL',
  'Headers',
]);
