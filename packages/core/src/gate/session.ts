// Session gate: reads state only, never scans. Speaks only when there is something to say, in at most
// 120 tokens, with no excerpt from repository files.

import { PRODUCT } from '../product';
import { plural } from '../util/plural';
import { makeDecision, pass } from './messages';
import type { GateDecision } from './types';
import type { ProjectState } from './state';

/** Roughly 120 tokens. */
export const SESSION_MAX_CHARS = 480;

export function judgeSession(
  state: ProjectState | null,
  now: Date,
): { decision: GateDecision; state: ProjectState | null } {
  if (!state) return { decision: pass('session'), state };
  if (!state.introShown) {
    const st = { ...state, introShown: now.toISOString() };
    const text = [
      `${PRODUCT.displayName} is active here: it checks package installs, secrets in file writes, commits, pushes to the default branch and deploy commands, and blocks only new findings.`,
      `Full report: ${PRODUCT.cliName} scan · preview a command: ${PRODUCT.cliName} gate "<command>"`,
    ].join('\n');
    return { decision: makeDecision('session', 'note', text.slice(0, SESSION_MAX_CHARS), ''), state: st };
  }
  // known findings do not block; new ones still open at the last check do. Read from state only.
  const ls = state.lastScan;
  if (!ls) return { decision: pass('session'), state };
  const known = state.known ?? {};
  const open = (ls.open ?? ls.blocking.filter(f => !known[f.id]).map(f => f.id)).filter(id =>
    /^f_[a-z0-9]{6}$/.test(id),
  );
  const openSet = new Set(open);
  const knownHigh = ls.blocking.filter(f => !openSet.has(f.id) && (f.severity === 'critical' || f.severity === 'high'));
  const kc = knownHigh.filter(f => f.severity === 'critical').length,
    kh = knownHigh.length - kc;
  const parts: string[] = [];
  if (open.length)
    parts.push(
      `${PRODUCT.displayName}: at the last check, ${plural(open.length, 'new finding')} ${open.length === 1 ? 'blocks' : 'block'} deploys and pushes: ${open.slice(0, 5).join(', ')}${open.length > 5 ? ' …' : ''}. Fix them or see ${PRODUCT.cliName} scan --only ${open.slice(0, 5).join(',')}`,
    );
  if (kc + kh > 0)
    parts.push(
      `${open.length ? 'Also' : `${PRODUCT.displayName}: at the last check this project had`} ${plural(kc + kh, 'known finding')} at high or above in the baseline (critical ${kc}, high ${kh}); ${kc + kh === 1 ? 'it does' : 'they do'} not block, new findings do. List: ${PRODUCT.cliName} scan`,
    );
  if (!parts.length) return { decision: pass('session'), state };
  return { decision: makeDecision('session', 'note', parts.join('\n').slice(0, SESSION_MAX_CHARS), ''), state };
}
