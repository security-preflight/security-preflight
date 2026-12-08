// The gate's pure logic in core: known findings, rules that had not run before, the safety net, scope, messages,
// the session gate and the write guard.
import { describe, it, expect } from 'vitest';
import { judgeShip, type ShipInput } from '../packages/core/src/gate/ship';
import { newState } from '../packages/core/src/gate/state';
import { clean, makeDecision, merge } from '../packages/core/src/gate/messages';
import { judgeSession } from '../packages/core/src/gate/session';
import { writeGuard } from '../packages/core/src/gate/write';
import type { Finding } from '../packages/core/src/schema/types';
import { FAKE } from './support/fake';

const NOW = new Date('2026-12-08T12:00:00Z');
let n = 0;
function f(rule: string, over: Partial<Finding> = {}): Finding {
  const id = 'f_' + (100000 + n++).toString(36).padStart(6, '0').slice(-6);
  return {
    id,
    rule,
    title: `${rule} finding`,
    severity: 'high',
    status: 'confirmed',
    project: '.',
    location: { file: 'src/a.ts', startLine: 1, endLine: 1 },
    occurrences: 1,
    evidence: '',
    why: '',
    fix: { summary: '', steps: [] },
    verify: '',
    docs: '',
    scope: 'project',
    ...over,
  };
}
const DIG = { config: 'c', baseline: 'b', inline: 0, configIgnores: [] as string[] };
function input(over: Partial<ShipInput>): ShipInput {
  return {
    state: newState('/r', NOW),
    findings: [],
    failOn: 'high',
    rules: ['INJ001', 'SEC001', 'DEP003'],
    depsFresh: true,
    baseline: new Set(),
    what: 'wrangler deploy',
    gate: 'ship',
    digests: DIG,
    complete: true,
    now: NOW,
    ...over,
  };
}

describe('ship judgement: known findings', () => {
  it('first run: everything blocking is known, a note; then only new findings deny; fixed ones leave the list', () => {
    const old = f('INJ001');
    const first = judgeShip(input({ findings: [old, f('INJ001', { severity: 'medium' })] }));
    expect(first.decision.decision).toBe('note');
    expect(Object.keys(first.state.known!)).toEqual([old.id]);
    const fresh = f('SEC001', { severity: 'critical' });
    const second = judgeShip(input({ state: first.state, findings: [old, fresh] }));
    expect(second.decision.decision).toBe('deny');
    expect(second.decision.findings).toEqual([fresh.id]);
    expect(second.state.known![fresh.id]).toBeUndefined();
    const third = judgeShip(input({ state: second.state, findings: [] }));
    expect(third.decision.decision).toBe('pass');
    expect(third.state.known).toEqual({});
    // the old finding coming back is new now
    expect(judgeShip(input({ state: third.state, findings: [old] })).decision.decision).toBe('deny');
  });
  it('suppressed findings, reviews that are not blocking and findings below the threshold do not block', () => {
    const s = judgeShip(input({ findings: [], rules: ['INJ001', 'AUTH001'] })).state;
    const list = [
      f('INJ001', { suppressed: { reason: 'x', source: 'config' } }),
      f('AUTH001', { status: 'needs_review' }),
      f('INJ001', { severity: 'medium' }),
    ];
    const r = judgeShip(input({ state: s, findings: list, rules: ['INJ001', 'AUTH001'] }));
    expect(r.decision.decision).toBe('note'); // the review is new and is mentioned once
    expect(judgeShip(input({ state: r.state, findings: list, rules: ['INJ001', 'AUTH001'] })).decision.decision).toBe(
      'pass',
    );
    expect(
      judgeShip(
        input({
          state: s,
          findings: [f('AUTH001', { status: 'needs_review', blocking: true })],
          rules: ['INJ001', 'AUTH001'],
        }),
      ).decision.decision,
    ).toBe('deny');
  });
  it('findings of a rule that did not run before are known everywhere, with a note; never a deny', () => {
    const s = judgeShip(input({ findings: [], rules: ['INJ001'] })).state;
    const sub = f('DEP003', { project: 'mobile' });
    const r = judgeShip(
      input({ state: s, findings: [sub], rules: ['INJ001', 'DEP003'], inScope: x => x.project === '.' }),
    );
    expect(r.decision.decision).toBe('note');
    expect(r.state.known![sub.id]).toBeTruthy();
    expect(
      judgeShip(
        input({ state: r.state, findings: [sub], rules: ['INJ001', 'DEP003'], inScope: x => x.project === 'mobile' }),
      ).decision.decision,
    ).toBe('pass');
  });
  it('out-of-scope new findings do not block this ship, and are not made known', () => {
    const s = judgeShip(input({ findings: [] })).state;
    const sub = f('DEP003', { project: 'mobile' });
    const w = judgeShip(
      input({ state: s, findings: [sub], inScope: x => x.project === 'worker' || x.scope === 'repo' }),
    );
    expect(w.decision.decision).toBe('pass');
    expect(w.state.known![sub.id]).toBeUndefined();
    expect(
      judgeShip(input({ state: w.state, findings: [sub], inScope: x => x.project === 'mobile' })).decision.decision,
    ).toBe('deny');
    const repo = f('SEC001', { project: 'mobile', scope: 'repo', severity: 'critical' });
    expect(
      judgeShip(input({ state: s, findings: [repo], inScope: x => x.project === 'worker' || x.scope === 'repo' }))
        .decision.decision,
    ).toBe('deny');
  });
  it('dependency findings of an earlier complete check stand when lookups did not run; their known entries are kept', () => {
    const dep = f('DEP002', { severity: 'critical' });
    const s1 = judgeShip(input({ findings: [dep] })).state;
    expect(s1.depCheck!.ids).toEqual([dep.id]);
    const s2 = judgeShip(input({ state: s1, findings: [], depsFresh: false })).state;
    expect(s2.known![dep.id]).toBeTruthy();
  });
  it('safety net: a config change nobody confirmed asks once; an ask through the gate in between keeps it quiet', () => {
    const s = judgeShip(input({ findings: [] })).state;
    const changed = { ...DIG, config: 'c2', configIgnores: ['f_aaaaaa: "because"'] };
    const r = judgeShip(input({ state: s, digests: changed }));
    expect(r.decision.decision).toBe('ask');
    expect(r.decision.agent_message).toMatch(/security-preflight\.config\.json changed/);
    expect(judgeShip(input({ state: r.state, digests: changed })).decision.decision).toBe('pass');
    const asked = { ...r.state, weakenAskAt: new Date(NOW.getTime() + 1000).toISOString() };
    expect(
      judgeShip(input({ state: asked, digests: { ...changed, inline: 3 }, now: new Date(NOW.getTime() + 2000) }))
        .decision.decision,
    ).toBe('pass');
  });
  it('deny messages stay within 25 lines and 2,000 characters, with ids and the commands', () => {
    const s = judgeShip(input({ findings: [] })).state;
    const many = Array.from({ length: 60 }, () => f('SEC001', { severity: 'critical', title: 'x'.repeat(300) }));
    const d = judgeShip(input({ state: s, findings: many })).decision;
    expect(d.decision).toBe('deny');
    expect(d.agent_message.split('\n').length).toBeLessThanOrEqual(25);
    expect(d.agent_message.length).toBeLessThanOrEqual(2000);
    expect(d.user_message.split('\n').length).toBeLessThanOrEqual(3);
    expect(d.agent_message).toMatch(/scan --only f_/);
  });
});

describe('messages', () => {
  it('untrusted values lose control characters, newlines and secrets, and are capped', () => {
    const key = FAKE.github();
    const s = clean(`evil\u001b[31m\nname${String.fromCharCode(0x202e)} ${key} ${'y'.repeat(400)}`, 120);
    expect(s).not.toMatch(/[\u0000-\u001f]/);
    expect(s).not.toContain(String.fromCharCode(0x202e));
    expect(s).not.toContain(key);
    expect(s.length).toBeLessThanOrEqual(120);
  });
  it('merge keeps the strictest decision and the caps', () => {
    const a = makeDecision('install', 'note', 'n', '');
    const b = makeDecision('ship', 'deny', Array(40).fill('line'), ['u1', 'u2', 'u3', 'u4']);
    const m = merge([a, b]);
    expect(m.decision).toBe('deny');
    expect(m.agent_message.split('\n').length).toBeLessThanOrEqual(25);
    expect(m.user_message.split('\n').length).toBeLessThanOrEqual(3);
  });
});

describe('session gate', () => {
  it('speaks once with the intro, then only about known high findings, within 120 tokens', () => {
    const s0 = newState('/r', NOW);
    const a = judgeSession(s0, NOW);
    expect(a.decision.decision).toBe('note');
    expect(a.decision.agent_message.length).toBeLessThanOrEqual(480);
    const b = judgeSession(a.state, NOW);
    expect(b.decision.decision).toBe('pass');
    const ref = (id: string, severity: 'critical' | 'high') => ({
      id,
      rule: 'SEC001',
      title: 't',
      severity,
      status: 'confirmed' as const,
      blocking: false,
      file: 'a.ts',
      line: 1,
      project: '.',
      scope: 'project' as const,
    });
    const known = {
      f_aaaaa1: { rule: 'SEC001', severity: 'critical' as const, at: '' },
      f_aaaaa2: { rule: 'SEC001', severity: 'high' as const, at: '' },
      f_aaaaa3: { rule: 'SEC001', severity: 'high' as const, at: '' },
    };
    const blocking = [ref('f_aaaaa1', 'critical'), ref('f_aaaaa2', 'high'), ref('f_aaaaa3', 'high')];
    const c = judgeSession(
      {
        ...a.state!,
        known,
        lastScan: { at: '', blocking, reviewsSeen: [], highOrAbove: { critical: 1, high: 2 }, open: [] },
      },
      NOW,
    );
    expect(c.decision.agent_message).toMatch(/at the last check this project had 3 known findings/);
    expect(c.decision.agent_message).not.toMatch(/new findings? blocks? deploys/);
    // a new finding that blocks is never called known
    const d = judgeSession(
      {
        ...a.state!,
        known,
        lastScan: {
          at: '',
          blocking: [...blocking, ref('f_bbbbb1', 'critical')],
          reviewsSeen: [],
          highOrAbove: { critical: 1, high: 2 },
          open: ['f_bbbbb1'],
        },
      },
      NOW,
    );
    expect(d.decision.agent_message).toMatch(/at the last check, 1 new finding blocks deploys and pushes: f_bbbbb1/);
    expect(d.decision.agent_message).toMatch(/Also 3 known findings/);
    expect(d.decision.agent_message.length).toBeLessThanOrEqual(480);
    // state without an `open` list: it is worked out from the known list
    const e = judgeSession(
      {
        ...a.state!,
        known: {},
        lastScan: {
          at: '',
          blocking: [ref('f_ccccc1', 'high')],
          reviewsSeen: [],
          highOrAbove: { critical: 0, high: 1 },
        },
      },
      NOW,
    );
    expect(e.decision.agent_message).toMatch(/1 new finding blocks/);
    expect(e.decision.agent_message).not.toMatch(/known/);
  });
});

describe('write guard', () => {
  const never = {
    isIgnored: () => {
      throw new Error('not asked');
    },
  };
  it('asks git only for a secret in a secrets file', async () => {
    expect((await writeGuard('src/a.ts', ['const a = 1'], never)).decision).toBe('pass');
    expect((await writeGuard('src/a.ts', [`const a = '${FAKE.openai()}'`], never)).decision).toBe('deny');
    expect((await writeGuard('.dev.vars', [`KEY=${FAKE.openai()}`], { isIgnored: () => true })).decision).toBe('pass');
    expect((await writeGuard('.dev.vars', [`KEY=${FAKE.openai()}`], { isIgnored: () => null })).agent_message).toMatch(
      /not in a git repository/,
    );
    expect((await writeGuard('.env.example', [`KEY=${FAKE.openai()}`], never)).decision).toBe('deny');
  });
});
