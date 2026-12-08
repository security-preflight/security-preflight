// Guards: does a check stop callers before the route's code runs?
import type { ScanContext } from '../context';
import type { Evidence, GuardKind, IdentitySource } from '../schema/types';
import { dotted, unwrap, walk, isFnNode } from '../code/parse';
import { callsIn, resolveFnByName, visibleVars, importOf, type FnRef } from './resolve';
import { bindingNames, callEffects } from './effects';
import { emptyGuard, type GuardInfo } from './types';

type N = any;

export const EXIT_AUTH =
  /\b40[13]\b|unauthori[sz]ed|forbidden|not[ _-]?authori[sz]ed|access[ _-]?denied|permission[ _-]?denied|\bdenied\b|login[ _-]?required|sign[ _-]?in|\/login|UNAUTH|FORBIDDEN|NOT_AUTH|bad[ _-]?token|invalid[ _-]?token|no[ _-]?token|missing[ _-]?token|wrong (pin|password|key)/i;
export const STRONG_AUTH =
  /isAdmin|is_admin|auth|session|token|verif|permission|logged|bearer|jwt|cookie|signature|api_?key|secret|password|credential|isOwner|isStaff|isRoot|isSuper|requireUser|currentUser|getUser|opsCan|can[A-Z]\w*\(|hasRole|role|setup_?key|admin_?key|\bpin\b|\bkey\b|access/i;
const NON_AUTH_EXIT =
  /\b(400|404|405|409|413|415|422|429|500|503)\b|bad[_ ]request|not[_ ]found|required\b(?!.*login)|invalid (json|body|input)|method/i;
const GUARD_CALL_NAME =
  /^(require|assert|ensure|check|verify|authenticate|authorize|guard|protect|must|only)[A-Z_]?\w*$|^(auth|isAuthed|isAdmin|adminOnly|authed|withAuth|requireAuth|getAuthedUser|authUser)$/;
const IDENTITY_HEADER =
  /(?:headers?\.get|\.header|getHeader|headers\[)\s*\(?\s*['"`](x-(?:user|admin|staff|account|member|customer|owner|tenant|property|hotel|role|email|uid|employee|vendor|waiter|manager|operator|org|team|client|device)[\w-]*|x-role|x-admin|x-is-admin|x-auth-user|x-email)['"`]/gi;
const CLIENT_PARAM =
  /(?:query|param|searchParams\.get)\s*\(\s*['"`](user_?id|userId|role|isAdmin|is_admin|admin|uid|email)['"`]|\bbody\.(role|isAdmin|is_admin|userId|user_id)\b/i;

export function guardKinds(text0: string): GuardKind[] {
  const k = new Set<GuardKind>();
  if (/turnstile|captcha/i.test(text0)) k.add('challenge');
  const text = text0.replace(/\w*(TURNSTILE|CAPTCHA)\w*/gi, '');
  if (/cf-access-jwt-assertion|cf_authorization/i.test(text)) k.add('access_jwt');
  if (/['"`]authorization['"`]|bearer|\.authorization\b/i.test(text)) k.add('bearer');
  if (/cookie|getSignedCookie|session/i.test(text)) k.add('session');
  if (/jwt|jose|jwtVerify|verifyToken|verify\(\s*token/i.test(text)) k.add('jwt');
  if (
    /x-[\w-]*(key|token|secret|pass)['"`]|api[-_]?key|setup[-_]?key|admin[-_]?key|env\.[A-Z0-9_]*(KEY|TOKEN|SECRET|PASS(WORD)?)\b|CRON_SECRET|timingSafeEqual/.test(
      text,
    )
  )
    k.add('api_key');
  if (/['"`]basic |basicAuth|atob\(/i.test(text)) k.add('basic');
  if (/signature|hmac|crypto\.subtle\.verify|constructEvent/i.test(text)) k.add('signature');
  if (/turnstile|challenges\.cloudflare\.com|recaptcha|hcaptcha/i.test(text)) k.add('challenge');
  if (/rate.?limit|\.limit\(\s*\{/i.test(text)) k.add('rate_limit');
  return [...k];
}

const VERIFYING: GuardKind[] = ['bearer', 'session', 'jwt', 'access_jwt', 'api_key', 'basic', 'signature'];

export function identityOf(text: string, kinds: GuardKind[]): { source: IdentitySource; headers: string[] } {
  const headers = [...text.matchAll(IDENTITY_HEADER)]
    .map(m => m[1].toLowerCase())
    .filter(h => !/-(password|passwd|pass|key|token|secret|pin|code)$/.test(h));
  const verifying = kinds.some(k => VERIFYING.includes(k));
  if (headers.length && !verifying) return { source: 'client_header', headers: [...new Set(headers)] };
  if (CLIENT_PARAM.test(text) && !verifying) return { source: 'client_param', headers: [] };
  if (verifying) return { source: 'verified_token', headers: [] };
  return { source: 'unknown', headers: [] };
}

/** Statements that end control flow in a branch. */
function exitOf(stmt: N): N | null {
  stmt = unwrap(stmt);
  if (!stmt) return null;
  if (stmt.type === 'ReturnStatement' || stmt.type === 'ThrowStatement') return stmt;
  if (stmt.type === 'BlockStatement' && stmt.body.length) {
    const lastS = stmt.body[stmt.body.length - 1];
    if (lastS.type === 'ReturnStatement' || lastS.type === 'ThrowStatement') return lastS;
  }
  if (stmt.type === 'ExpressionStatement') {
    const e = unwrap(stmt.expression);
    // c.res = ... ; or a call that throws is not visible here
    if (e?.type === 'CallExpression' && /^(error|abort|deny|reject|unauthori[sz]ed|forbidden)$/i.test(dotted(e.callee)))
      return stmt;
  }
  return null;
}

function isNextCall(n: N, nextNames: Set<string>): boolean {
  n = unwrap(n);
  if (!n) return false;
  if (n.type === 'AwaitExpression') return isNextCall(n.argument, nextNames);
  if (n.type !== 'CallExpression') return false;
  if (n.callee.type === 'Identifier') return nextNames.has(n.callee.name);
  return (
    (n.callee.type === 'MemberExpression' || n.callee.type === 'OptionalMemberExpression') &&
    !n.callee.computed &&
    n.callee.property?.name === 'next' &&
    n.arguments.length === 0 &&
    /^(context|ctx|c|event)$/.test(dotted(n.callee.object))
  );
}

function containsNext(node: N, nextNames: Set<string>): boolean {
  let found = false;
  walk(node, n => {
    if (found || isFnNode(n)) return false;
    if (isNextCall(n, nextNames)) {
      found = true;
      return false;
    }
  });
  return found;
}

export interface GuardScanOptions {
  mode: 'handler' | 'middleware';
  nextNames?: Set<string>;
  routePath?: string;
  depth?: number;
}

export interface GuardHit {
  kinds: GuardKind[];
  identity: IdentitySource;
  clientHeaders: string[];
  names: string[];
  evidence: Evidence;
  certain: boolean;
}

const throwsMemo = new WeakMap<object, Map<number, boolean>>();

/** Does the function reject callers by throwing or returning an auth error? (for `await requireUser(c)`) */
export function rejectsCaller(ctx: ScanContext, f: FnRef, depth = 0): boolean {
  let memo = throwsMemo.get(f.model);
  if (!memo) {
    memo = new Map();
    throwsMemo.set(f.model, memo);
  }
  const key = f.fn.id;
  if (memo.has(key)) return memo.get(key)!;
  memo.set(key, false);
  let r = false;
  for (const t of f.model.throws)
    if (t.fnId === f.fn.id && t.expr && EXIT_AUTH.test(t.expr.text)) {
      r = true;
      break;
    }
  if (!r && depth < 2) {
    // calls inside try { } whose catch swallows the error do not reject the caller
    const tries: Array<[number, number]> = [];
    walk(f.fn.node, n => {
      if (n !== f.fn.node && isFnNode(n)) return false;
      if (n.type === 'TryStatement' && n.handler) {
        let rethrows = false;
        walk(n.handler.body, m => {
          if (m.type === 'ThrowStatement') rethrows = true;
        });
        if (!rethrows) tries.push([n.block.start, n.block.end]);
      }
    });
    for (const c of callsIn(f.model, f.fn.start, f.fn.end)) {
      if (c.fnId !== f.fn.id) continue;
      if (tries.some(([a, b]) => c.start >= a && c.end <= b)) continue;
      if (/^\s*\.\s*catch\s*\(/.test((ctx.text(f.file) ?? '').slice(c.end, c.end + 40))) continue;
      const nm = c.callee.replace(/\(\)$/, '');
      if (!/^[A-Za-z_$][\w$]*$/.test(nm)) continue;
      const g = resolveFnByName(ctx, f.file, nm, c.fnId);
      if (g && g.fn.id !== f.fn.id && rejectsCaller(ctx, g, depth + 1)) {
        r = true;
        break;
      }
    }
  }
  memo.set(key, r);
  return r;
}

/** Text that decides a check: the test plus the helpers it calls and the variables it reads. */
function decisionText(
  ctx: ScanContext,
  file: string,
  test: N,
  fnId: number,
  extraStmts: N[] = [],
): { text: string; names: string[] } {
  const t = ctx.text(file) ?? '';
  let text = t.slice(test.start, test.end);
  const names: string[] = [];
  const model = ctx.model(file)!;
  const addFn = (name: string, from: number) => {
    const f = resolveFnByName(ctx, file, name, from);
    if (f) {
      names.push(f.fn.name || name);
      const ft = ctx.text(f.file) ?? '';
      text += '\n' + ft.slice(f.fn.start, Math.min(f.fn.end, f.fn.start + 6000));
      // one more level
      for (const c of callsIn(f.model, f.fn.start, Math.min(f.fn.end, f.fn.start + 6000)).slice(0, 15)) {
        const nm = c.callee.replace(/\(\)$/, '');
        if (/^[A-Za-z_$][\w$]*$/.test(nm) && nm !== name) {
          const g = resolveFnByName(ctx, f.file, nm, c.fnId);
          if (g && g.fn.id !== f.fn.id)
            text += '\n' + (ctx.text(g.file) ?? '').slice(g.fn.start, Math.min(g.fn.end, g.fn.start + 3000));
        }
      }
    } else {
      names.push(name);
      const imp = importOf(ctx, file, name.split('.')[0]);
      if (imp && !imp.target) text += `\n/*import ${imp.source}:${imp.imported}*/`;
    }
  };
  for (const c of callsIn(model, test.start, test.end)) {
    const nm = c.callee.replace(/\(\)$/, '');
    if (/^[A-Za-z_$][\w$]*$/.test(nm)) addFn(nm, c.fnId);
    else names.push(nm);
  }
  // identifiers in the test: follow their initialisers
  const ids = new Set<string>();
  walk(test, n => {
    if (n.type === 'Identifier') ids.add(n.name);
  });
  const queue = [...ids].map(id => ({ id, d: 0 }));
  const seenIds = new Set<string>(ids);
  while (queue.length) {
    const { id, d } = queue.shift()!;
    for (const v of visibleVars(model, id, fnId).slice(0, 3)) {
      if (!v.init) continue;
      text += '\n' + v.init.text;
      if (d < 3)
        for (const nid of v.init.ids)
          if (!seenIds.has(nid)) {
            seenIds.add(nid);
            queue.push({ id: nid, d: d + 1 });
          }
      for (const c of callsIn(model, v.init.start, v.init.end)) {
        const nm = c.callee.replace(/\(\)$/, '');
        if (/^[A-Za-z_$][\w$]*$/.test(nm)) addFn(nm, c.fnId);
        else names.push(nm);
      }
    }
  }
  for (const s of extraStmts) text += '\n' + t.slice(s.start, s.end);
  return { text, names };
}

function lineOfPos(ctx: ScanContext, file: string, pos: number): number {
  return ctx.lineAt(file, pos);
}

export interface BodyGuardResult {
  hits: GuardHit[];
  /** Something auth-like was seen that we cannot place before the effects. */
  unclear: Evidence[];
  /** Middleware bypasses: literal path prefixes, or '?' for a bypass we cannot read. */
  bypass: string[];
}

function flattenStatements(body: N): N[] {
  const out: N[] = [];
  const push = (s: N) => {
    if (!s) return;
    if (s.type === 'BlockStatement') {
      for (const x of s.body) push(x);
      return;
    }
    if (s.type === 'TryStatement') {
      for (const x of s.block.body) push(x);
      return;
    }
    out.push(s);
  };
  if (body?.type === 'BlockStatement') for (const s of body.body) push(s);
  else if (body) out.push({ type: 'ReturnStatement', argument: body, start: body.start, end: body.end });
  return out;
}

function hasWriteEffect(ctx: ScanContext, file: string, node: N): boolean {
  const model = ctx.model(file);
  if (!model) return false;
  const b = bindingNames(ctx, file);
  for (const c of callsIn(model, node.start, node.end)) {
    for (const e of callEffects(ctx, model, c, b)) if (e !== 'db_read') return true;
  }
  return false;
}

/** Scan the top of a function body (or a list of statements) for guards. */
export function scanStatements(
  ctx: ScanContext,
  file: string,
  stmts: N[],
  fnId: number,
  opts: GuardScanOptions,
): BodyGuardResult {
  const res: BodyGuardResult = { hits: [], unclear: [], bypass: [] };
  const model = ctx.model(file);
  if (!model) return res;
  const nextNames = opts.nextNames ?? new Set<string>();
  const src = ctx.text(file) ?? '';
  for (const s0 of stmts) {
    const s = unwrap(s0);
    if (opts.mode === 'middleware' && s.type !== 'IfStatement' && containsNext(s, nextNames)) break;
    if (s.type === 'IfStatement') {
      const ex = exitOf(s.consequent);
      const testText = src.slice(s.test.start, s.test.end);
      if (
        opts.mode === 'middleware' &&
        ex &&
        ex.type === 'ReturnStatement' &&
        ex.argument &&
        isNextCall(ex.argument, nextNames)
      ) {
        // conditional bypass
        const lits = [...testText.matchAll(/['"`](\/[^'"`]*)['"`]/g)].map(m => m[1]);
        res.bypass.push(...(lits.length ? lits : ['?']));
        continue;
      }
      if (opts.mode === 'middleware' && containsNext(s.consequent, nextNames)) {
        const lits = [...testText.matchAll(/['"`](\/[^'"`]*)['"`]/g)].map(m => m[1]);
        res.bypass.push(...(lits.length ? lits : ['?']));
        // the alternate may hold the rejection
        if (s.alternate && exitOf(s.alternate)) {
          const altText = src.slice(s.alternate.start, s.alternate.end);
          if (EXIT_AUTH.test(altText)) {
            const dt = decisionText(ctx, file, s.test, fnId);
            const kinds = guardKinds(dt.text);
            const id = identityOf(dt.text, kinds);
            res.hits.push({
              kinds,
              identity: id.source,
              clientHeaders: id.headers,
              names: dt.names,
              certain: false,
              evidence: {
                file,
                line: lineOfPos(ctx, file, s.start),
                note: 'check before next(): ' + testText.slice(0, 80),
              },
            });
          }
        }
        break;
      }
      if (ex) {
        const exitText = src.slice(ex.start, ex.end);
        const dt = decisionText(ctx, file, s.test, fnId);
        const exitAuth = EXIT_AUTH.test(exitText) && !/\b(400|404|422)\b/.test(exitText.replace(/40[13]/g, ''));
        let retVarAuth = false;
        if (ex.type === 'ReturnStatement' && ex.argument?.type === 'Identifier') {
          for (const v of visibleVars(model, ex.argument.name, fnId))
            if (
              v.init &&
              (STRONG_AUTH.test(v.init.text) || GUARD_CALL_NAME.test((v.init.name || '').replace(/\(\)$/, '')))
            )
              retVarAuth = true;
        }
        const strong = STRONG_AUTH.test(testText) || STRONG_AUTH.test(dt.names.join(' '));
        const notAuth =
          /\.method\b|origin|referer|content-type|user-agent/i.test(testText) &&
          !STRONG_AUTH.test(testText.replace(/origin|referer/gi, ''));
        const negative =
          /^\s*!|!==?|===?\s*(null|undefined|false|0)\b|instanceof\s+Response|\.ok\s*===?\s*false|<\s*\d|\bnot\b/i.test(
            testText,
          );
        const isGuard = !notAuth && (exitAuth || retVarAuth || (strong && negative && !NON_AUTH_EXIT.test(exitText)));
        if (isGuard) {
          const kinds = guardKinds(dt.text);
          const id = identityOf(dt.text, kinds);
          res.hits.push({
            kinds,
            identity: id.source,
            clientHeaders: id.headers,
            names: dt.names,
            certain: true,
            evidence: { file, line: lineOfPos(ctx, file, s.start), note: testText.slice(0, 100).replace(/\s+/g, ' ') },
          });
          continue;
        }
        if (strong && EXIT_AUTH.test(exitText))
          res.unclear.push({ file, line: lineOfPos(ctx, file, s.start), note: testText.slice(0, 80) });
      } else if (EXIT_AUTH.test(src.slice(s.start, s.end)) && STRONG_AUTH.test(testText)) {
        res.unclear.push({
          file,
          line: lineOfPos(ctx, file, s.start),
          note: 'auth check inside a branch: ' + testText.slice(0, 60).replace(/\s+/g, ' '),
        });
      }
      if (opts.mode === 'handler' && hasWriteEffect(ctx, file, s)) break;
      continue;
    }
    // calls that throw on failure: await requireUser(c)
    const directCalls = callsIn(model, s.start, s.end).filter(c => c.fnId === fnId);
    let guarded = false;
    for (const c of directCalls.slice(0, 6)) {
      const nm = c.callee.replace(/\(\)$/, '');
      if (!/^[A-Za-z_$][\w$]*$/.test(nm)) continue;
      const f = resolveFnByName(ctx, file, nm, fnId);
      if (/^\s*\.\s*catch\s*\(/.test(src.slice(c.end, c.end + 40))) continue;
      if (f && rejectsCaller(ctx, f)) {
        const ft = (ctx.text(f.file) ?? '').slice(f.fn.start, Math.min(f.fn.end, f.fn.start + 6000));
        const kinds = guardKinds(ft);
        const id = identityOf(ft, kinds);
        res.hits.push({
          kinds,
          identity: id.source,
          clientHeaders: id.headers,
          names: [f.fn.name || nm],
          certain: true,
          evidence: { file, line: c.line, note: `${nm}() throws when the caller is not allowed` },
        });
        guarded = true;
        break;
      }
      if (!f && GUARD_CALL_NAME.test(nm)) {
        res.unclear.push({ file, line: c.line, note: `${nm}() may reject callers; its code was not found` });
      }
    }
    if (guarded) continue;
    if (opts.mode === 'handler' && hasWriteEffect(ctx, file, s)) break;
    if (s.type === 'ReturnStatement') break;
  }
  return res;
}

export function bodyStatements(fnNode: N): N[] {
  return flattenStatements(fnNode.body);
}

/** Analyse a function used as middleware: is it a guard, and for which paths does it step aside? */
export function middlewareGuard(
  ctx: ScanContext,
  f: FnRef,
  routePath: string,
): { hit: GuardHit | null; unclear: Evidence | null } {
  const node = f.fn.node as N;
  const nextName = f.fn.params[1] || 'next';
  const nextNames = new Set([nextName, 'next']);
  const res = scanStatements(ctx, f.file, bodyStatements(node), f.fn.id, { mode: 'middleware', nextNames, routePath });
  const fnText = (ctx.text(f.file) ?? '').slice(f.fn.start, f.fn.end);
  const bypassed = res.bypass.some(
    b =>
      b !== '?' && (routePath === b || routePath.startsWith(b.endsWith('/') ? b : b + '/') || routePath.startsWith(b)),
  );
  if (bypassed) return { hit: null, unclear: null };
  const unknownBypass = res.bypass.includes('?');
  const ev = (note: string): Evidence => ({ file: f.file, line: f.fn.line, note });
  if (res.hits.length) {
    const h = merge(res.hits);
    if (unknownBypass)
      return { hit: null, unclear: ev(`${f.fn.name || 'middleware'} skips its check for some requests`) };
    return {
      hit: { ...h, evidence: { ...h.evidence, note: `middleware ${f.fn.name || ''}: ${h.evidence.note}`.trim() } },
      unclear: null,
    };
  }
  // throttles: a rate limit or a challenge is recorded, but it is not a login
  if (
    /rate.?limit|ratelimit|\.limit\(\s*\{|turnstile|captcha/i.test(fnText) &&
    /\b429\b|too many|challenge|\b403\b/i.test(fnText)
  ) {
    const kinds = guardKinds(fnText).filter(k => k === 'rate_limit' || k === 'challenge');
    if (kinds.length)
      return {
        hit: {
          kinds,
          identity: 'unknown',
          clientHeaders: [],
          names: [f.fn.name],
          certain: true,
          evidence: ev(`${f.fn.name || 'middleware'}: ${kinds.join(', ')}`),
        },
        unclear: null,
      };
  }
  // rejecting somewhere before next(), structure too complex for a straight read
  if (EXIT_AUTH.test(fnText) && /\bnext\b/.test(fnText)) {
    const kinds = guardKinds(fnText);
    const id = identityOf(fnText, kinds);
    if (!unknownBypass && id.source === 'client_header') {
      return {
        hit: {
          kinds,
          identity: id.source,
          clientHeaders: id.headers,
          names: [f.fn.name],
          certain: false,
          evidence: ev(`middleware ${f.fn.name} trusts ${id.headers.join(', ')}`),
        },
        unclear: null,
      };
    }
    return { hit: null, unclear: ev(`${f.fn.name || 'middleware'} may reject callers; flow is conditional`) };
  }
  return { hit: null, unclear: null };
}

function merge(hits: GuardHit[]): GuardHit {
  const kinds = [...new Set(hits.flatMap(h => h.kinds))];
  const ch = [...new Set(hits.flatMap(h => h.clientHeaders))];
  const anyVerified = hits.some(h => h.identity === 'verified_token');
  const identity: IdentitySource = anyVerified
    ? 'verified_token'
    : ch.length
      ? 'client_header'
      : hits.some(h => h.identity === 'client_param')
        ? 'client_param'
        : 'unknown';
  return {
    kinds,
    identity,
    clientHeaders: ch,
    names: [...new Set(hits.flatMap(h => h.names))],
    evidence: hits[0].evidence,
    certain: hits.every(h => h.certain),
  };
}

/** Library middleware recognised by import source. */
export function libraryGuard(source: string, name: string): GuardKind | 'none' | 'unknown' {
  if (/^hono\/bearer-auth$/.test(source)) return 'bearer';
  if (/^hono\/basic-auth$/.test(source)) return 'basic';
  if (/^hono\/jwt$|^hono\/jwk$/.test(source)) return 'jwt';
  if (/cloudflare-access/.test(source)) return 'access_jwt';
  if (
    /^hono\/(cors|logger|etag|compress|pretty-json|secure-headers|timing|cache|body-limit|request-id|csrf|trailing-slash|powered-by|timeout|method-override|context-storage|language|combine)$/.test(
      source,
    )
  )
    return 'none';
  if (/^hono\/(cloudflare-workers|cloudflare-pages|serve-static|middleware)/.test(source) || /serveStatic/.test(name))
    return 'none';
  if (/clerk|auth0|lucia|better-auth|@auth\/|next-auth|supabase|firebase|kinde|stytch|workos/i.test(source))
    return 'unknown';
  if (
    /^(cors|logger|secureHeaders|prettyJSON|etag|compress|timing|cache|bodyLimit|requestId|csrf|poweredBy|trimTrailingSlash)$/.test(
      name,
    )
  )
    return 'none';
  return /auth|guard|protect|session|jwt|token|admin|access/i.test(name) ? 'unknown' : 'none';
}

export function combine(hitsInOrder: GuardHit[], unclear: Evidence[]): GuardInfo {
  const g = emptyGuard();
  if (hitsInOrder.length) {
    const m = merge(hitsInOrder);
    g.kinds = m.kinds;
    g.identity_source = m.identity;
    g.clientHeaders = m.clientHeaders;
    g.names = m.names;
    g.evidence = hitsInOrder.map(h => h.evidence).slice(0, 5);
    g.status = 'found';
    if (m.identity === 'client_header' || m.identity === 'client_param') g.status = 'found';
    return g;
  }
  if (unclear.length) {
    g.status = 'unknown';
    g.evidence = unclear.slice(0, 5);
    return g;
  }
  return g;
}
