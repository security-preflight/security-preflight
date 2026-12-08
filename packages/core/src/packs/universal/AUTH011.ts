import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import type { RouteInfo } from '../../surface/types';
import { routeId } from '../../surface/index';
import { serverFiles, lineOf, routeText, unguarded, AUTH_FLOW_PATH } from '../helpers';

/** x-device-id, x-install-id, x-<app>-device, x-<app>-device-id … */
const DEVICE_HEADER = /^x-([\w]+-)*(device|install|installation)(-?id)?$/i;
/** deviceId, device_id, installId, installationId (query or body field). */
const DEVICE_FIELD = /^(device_?id|deviceId|device|install_?id|installId|installation_?id|installationId)$/;
const READ_CALL = /(^|\.)(header|get|getHeader|query)$/;
const BODY_FIELD =
  /\b(?:body|data|payload|input|json|b|params)\??\.(deviceId|device_id|installId|install_id|installationId)\b|\{[^}]*\b(deviceId|device_id|installId|installationId)\b[^}]*\}\s*=\s*(?:await\s+)?(?:c\.req\.json|req(?:uest)?\.json|body)/;
const DATA_EFFECTS = ['db_read', 'db_write', 'kv_write', 'r2_write'];

export const AUTH011: Rule = {
  id: 'AUTH011',
  title: 'A device or install id is the only identity',
  severity: 'medium',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'The route reads or changes data that belongs to whoever sends this device id, and nothing else identifies the caller. Anyone who learns or guesses an id (from a log, a shared link, a screenshot, a short or sequential format) acts as that user.',
    fix: 'Treat the id as a bearer secret: generate it on the device with at least 128 random bits (crypto.randomUUID()), never show it to other users or put it in links or logs, and compare it server-side. Better: issue a signed session token at first launch and send that instead.',
    steps: [
      'Check how the app creates the id: random, at least 128 bits, created on the device.',
      'Make sure the id never appears in URLs, logs, shared content or responses about other users.',
      'Or replace it with a signed token issued by the server.',
    ],
    verify: "curl -s -H 'x-device-id: <another device id>' <base><route>   # must not return another user's data",
    bad: "app.get('/api/saved', async c => { const d = c.req.header('x-device-id'); return c.json(await c.env.DB.prepare('SELECT * FROM saved WHERE device = ?').bind(d).all()) })",
    good: "const d = c.req.header('x-device-id'); if (!d || !/^[0-9a-f-]{36}$/.test(d)) return c.json({ error: 'bad device' }, 400)   // random UUID v4 made on the device, never shown to others",
    refs: ['https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/'],
  },
  review: {
    question:
      'Is the device id random with at least 128 bits, created on the device, never shown to other users and never placed in links or logs?',
    confirm_if:
      'the id is short, sequential, derived from hardware, visible to other users, or appears in URLs or logs',
    dismiss_if:
      'it is a random UUID v4 (or longer) made on the device and kept private: then it works like a bearer secret. A valid dismissal says so, for example "crypto.randomUUID() on first launch, never displayed or logged"',
  },
  run(ctx, p, env) {
    // login, verify and sign-up routes check credentials; a device id sent there is not the identity
    const candidates = env.routes.filter(
      r => unguarded(r) && r.effects.some(e => DATA_EFFECTS.includes(e)) && !AUTH_FLOW_PATH.test(r.path),
    );
    if (!candidates.length) return [];
    const texts = new Map<RouteInfo, string>();
    const textOf = (r: RouteInfo) => {
      let t = texts.get(r);
      if (t === undefined) {
        t = routeText(ctx, r);
        texts.set(r, t);
      }
      return t;
    };
    const out: RawFinding[] = [];
    const seen = new Set<string>();
    // header and query reads, located at the read
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!READ_CALL.test(c.callee) || !/(req|request|headers|header|searchParams|query)/i.test(c.callee)) continue;
        const a = c.args[0];
        if (!a || a.k !== 'str') continue;
        const v = a.value ?? '';
        const isHeader = /header|headers/i.test(c.callee);
        if (!(isHeader ? DEVICE_HEADER.test(v) : DEVICE_FIELD.test(v))) continue;
        const affected = candidates.filter(r => textOf(r).includes(c.text.slice(0, 120)));
        if (!affected.length) continue;
        // one finding per read: `header('x-app-device') || query('device')` is one identity, not two
        const key = `${file}|${c.line}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({
          rule: 'AUTH011',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          group: v.toLowerCase(),
          anchor: `device:${v.toLowerCase()}`,
          status: 'needs_review',
          surface: affected.slice(0, 20).map(routeId),
          title: `${isHeader ? 'The ' + v + ' header' : 'The ' + v + ' parameter'} is the only identity on ${affected.length} ${affected.length === 1 ? 'route that uses' : 'routes that use'} stored data`,
          verify: `curl -s -H '${isHeader ? v : 'x-ignored'}: <another device id>' <base>${affected[0].path}   # must not return another device's data`,
        });
      }
    }
    // body fields, located at the route
    for (const r of candidates) {
      const m = BODY_FIELD.exec(textOf(r));
      if (!m) continue;
      const field = m[1] ?? m[2];
      const key = `${r.file}|body.${field}`;
      if (seen.has(key)) {
        const f = out.find(x => x.anchor === `device:body.${field}` && x.file === r.file);
        if (f && f.surface!.length < 20) f.surface!.push(routeId(r));
        continue;
      }
      seen.add(key);
      out.push({
        rule: 'AUTH011',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path}: identifies the caller by body.${field}, no other check`,
        group: `body.${field}`,
        anchor: `device:body.${field}`,
        status: 'needs_review',
        surface: [routeId(r)],
        title: `The ${field} field in the request body is the only identity on ${r.method} ${r.path}`,
      });
    }
    return out;
  },
};
