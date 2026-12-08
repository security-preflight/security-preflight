import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';
import { bindingNames, stringOf } from '../../surface/effects';

const KEY = /(session|\bsess\b|\botp\b|reset|magic|login|token|nonce|invite|passcode|2fa|mfa)/i;

export const CF012: Rule = {
  id: 'CF012',
  title: 'Sessions, OTPs or reset tokens stored in KV with no expiry',
  severity: 'low',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'Without an expiry, a stolen session or a leaked reset code works forever, and KV fills with dead keys.',
    fix: 'Pass { expirationTtl: seconds } (60 or more) to KV put for every session, OTP and reset token.',
    verify: 'Read the put call: it has expirationTtl or expiration.',
    bad: 'await env.KV.put(`session:${id}`, JSON.stringify(user))',
    good: 'await env.KV.put(`session:${id}`, JSON.stringify(user), { expirationTtl: 60 * 60 * 24 * 7 })',
    refs: ['https://developers.cloudflare.com/kv/api/write-key-value-pairs/#expiring-keys'],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const b = bindingNames(ctx, file);
      for (const c of model.calls) {
        const segs = c.callee.replace(/\(\)/g, '').split('.');
        if (segs[segs.length - 1] !== 'put') continue;
        const recv = segs[segs.length - 2] ?? '';
        if (!(b.kv.has(recv) || (!b.r2.has(recv) && /kv|sessions?$/i.test(recv)))) continue;
        if (c.args.length >= 3 && /expiration/i.test(c.args[2].text)) continue;
        if (c.args.length >= 3 && c.args[2].k === 'id') continue; // options built elsewhere
        const key = stringOf(model, c.args[0], c.fnId);
        if (!KEY.test(key) || /cache|stat|count|rate|config|setting/i.test(key)) continue;
        out.push({
          rule: 'CF012',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          anchor: key.slice(0, 40),
          status: 'confirmed',
        });
      }
    }
    return out;
  },
};
