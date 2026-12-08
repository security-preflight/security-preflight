// Decision objects and message hygiene. Every name, path and command echoed into a message is untrusted: control
// characters and newlines are stripped, lengths capped, values quoted, and secrets redacted. Gate messages carry rule id,
// title, location and finding id, never a code excerpt.

import { redact } from '../util/secrets';
import { GATE_SCHEMA, type DecisionKind, type GateDecision, type GateName } from './types';

export const AGENT_MAX_LINES = 25;
export const AGENT_MAX_CHARS = 2000;
export const USER_MAX_LINES = 3;
const USER_MAX_CHARS = 400;

// C0/C1 controls, bidi overrides and isolates, zero-width characters, line and paragraph separators
const CONTROL = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff]', 'g');
/** One untrusted value, made safe to print on one line. */
export function clean(s: unknown, max = 120): string {
  let t = String(s ?? '')
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(CONTROL, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  t = redact(t);
  // a token-looking run that redaction does not know (long, mixed) is cut rather than echoed whole
  t = t.replace(/[A-Za-z0-9_\-+/=]{60,}/g, m => m.slice(0, 12) + '…');
  return t.length > max ? t.slice(0, max - 1) + '…' : t;
}

/** Quoted untrusted value. */
export function q(s: unknown, max = 120): string {
  return '"' + clean(s, max).replace(/"/g, "'") + '"';
}

function capLines(text: string, maxLines: number, maxChars: number): string {
  let lines = text.split('\n').map(l => l.replace(/\s+$/, ''));
  if (lines.length > maxLines)
    lines = [...lines.slice(0, maxLines - 1), `… (${lines.length - maxLines + 1} more lines)`];
  let out = lines.join('\n');
  if (out.length > maxChars) out = out.slice(0, maxChars - 1) + '…';
  return out;
}

export function makeDecision(
  gate: GateName,
  decision: DecisionKind,
  agent: string[] | string = [],
  user: string[] | string = [],
  extra: Partial<GateDecision> = {},
): GateDecision {
  const a = Array.isArray(agent) ? agent.join('\n') : agent;
  const u = Array.isArray(user) ? user.join('\n') : user;
  return {
    schema: GATE_SCHEMA,
    gate,
    decision,
    ran: true,
    incomplete: null,
    ms: 0,
    agent_message: decision === 'pass' ? '' : capLines(redact(a), AGENT_MAX_LINES, AGENT_MAX_CHARS),
    user_message: decision === 'pass' ? '' : capLines(redact(u), USER_MAX_LINES, USER_MAX_CHARS),
    findings: [],
    packages: [],
    ...extra,
  };
}

export const pass = (gate: GateName = 'none', extra: Partial<GateDecision> = {}): GateDecision =>
  makeDecision(gate, 'pass', [], [], extra);

const RANK: Record<DecisionKind, number> = { pass: 0, note: 1, ask: 2, deny: 3 };

/** Several gates fired on one command: the strictest decision wins; messages of the non-pass ones are kept in order. */
export function merge(list: GateDecision[]): GateDecision {
  const real = list.filter(d => d.decision !== 'pass' || d.incomplete);
  if (!real.length) return list[0] ?? pass();
  const worst = real.reduce((a, b) => (RANK[b.decision] > RANK[a.decision] ? b : a));
  if (real.length === 1) return worst;
  const speaking = real.filter(d => d.decision !== 'pass');
  return {
    ...worst,
    ran: real.every(d => d.ran),
    incomplete: real.find(d => d.incomplete)?.incomplete ?? null,
    ms: Math.max(...list.map(d => d.ms)),
    agent_message: capLines(
      speaking
        .sort((a, b) => RANK[b.decision] - RANK[a.decision])
        .map(d => d.agent_message)
        .filter(Boolean)
        .join('\n'),
      AGENT_MAX_LINES,
      AGENT_MAX_CHARS,
    ),
    user_message: capLines(
      speaking
        .map(d => d.user_message)
        .filter(Boolean)
        .join('\n'),
      USER_MAX_LINES,
      USER_MAX_CHARS,
    ),
    findings: [...new Set(real.flatMap(d => d.findings))],
    packages: real.flatMap(d => d.packages),
  };
}

/** The answer when a gate could not finish: pass, or a note that the check did not run (once per session per reason). */
export function failOpen(
  gate: GateName,
  reason: 'timeout' | 'offline' | 'error',
  speak: boolean,
  what: string,
): GateDecision {
  const why = reason === 'timeout' ? 'ran out of time' : reason === 'offline' ? 'had no network' : 'failed';
  const d = speak
    ? makeDecision(
        gate,
        'note',
        `Security Preflight: the ${gate} check ${why} and did not judge ${what}. The command was not blocked.`,
        `Security Preflight: ${gate} check did not run (${reason}).`,
      )
    : pass(gate);
  d.ran = false;
  d.incomplete = reason;
  return d;
}
