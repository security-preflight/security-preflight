import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { findSecretFormats, isPlaceholder, entropy, SECRET_NAME, NOT_SECRET_NAME } from '../../util/secrets';

const VAR_SECRET_NAME =
  /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CLIENT_SECRET|SIGNING|SERVICE_ROLE|DATABASE_URL|DB_URL|CONNECTION_STRING|WEBHOOK_SECRET|_KEY$|^KEY$|_PIN$|SALT)/i;

export const CF001: Rule = {
  id: 'CF001',
  title: 'Secret in wrangler vars',
  severity: 'critical',
  category: 'secrets',
  pack: 'cloudflare',
  docs: {
    why: 'vars are plain text: they are stored in the config file (and git), shown in the dashboard and sent with every deploy. Anyone with repository or dashboard read access gets the secret.',
    fix: 'Remove the value from vars, store it with `wrangler secret put NAME` (and in .dev.vars for local development), and rotate it.',
    steps: [
      'Rotate the value at the provider.',
      'wrangler secret put NAME (for every environment).',
      'Delete the key from vars in the config.',
      'Add .dev.vars to .gitignore for local values.',
    ],
    verify: 'wrangler secret list shows NAME, and the config file no longer contains it.',
    bad: '"vars": { "STRIPE_SECRET_KEY": "sk_live_…" }',
    good: '"vars": { "APP_ENV": "production" }   # and: wrangler secret put STRIPE_SECRET_KEY',
    refs: [
      'https://developers.cloudflare.com/workers/configuration/environment-variables/',
      'https://developers.cloudflare.com/workers/configuration/secrets/',
    ],
  },
  run(ctx, p) {
    const w = p.wrangler;
    if (!w) return [];
    const out: RawFinding[] = [];
    for (const v of w.vars) {
      if (typeof v.value !== 'string') continue;
      const val = v.value;
      if (/INDEXNOW|VAPID_PUB|PUBLIC|PUBLISHABLE|SITE_KEY/i.test(v.name)) continue; // public by design
      const fmt = findSecretFormats(val).find(m => !m.review);
      const nameHit =
        VAR_SECRET_NAME.test(v.name) &&
        !NOT_SECRET_NAME.test(v.name) &&
        !/PUBLIC|PUBLISHABLE|SITE_KEY|INDEXNOW|VAPID_PUB|_ID$|_URL$|_EMAIL$|_HOST$|_MODE$|_MODEL$|_NAME$|_PREFIX$|_REGION$|_ENABLED$|_TTL$/.test(
          v.name,
        );
      const valueLooks =
        val.length >= 8 &&
        !isPlaceholder(val) &&
        !/^https?:\/\/[^@]*$/.test(val) &&
        !/^(true|false|\d+)$/i.test(val) &&
        entropy(val) >= 2.5;
      if (
        !fmt &&
        !(nameHit && valueLooks) &&
        !(
          SECRET_NAME.test(v.name) &&
          valueLooks &&
          entropy(val) > 3.5 &&
          val.length >= 20 &&
          !NOT_SECRET_NAME.test(v.name)
        )
      )
        continue;
      out.push({
        rule: 'CF001',
        project: p.root,
        file: w.file,
        line: v.line,
        evidence: `${v.env ? `env.${v.env}.` : ''}vars.${v.name} = [REDACTED${fmt ? ':' + fmt.type : ''}]`,
        anchor: `${v.env ?? ''}.${v.name}`,
        status: 'confirmed',
        severity: fmt ? 'critical' : 'high',
        title: `Secret ${v.name} stored in plain-text vars${v.env ? ` (env ${v.env})` : ''}`,
      });
    }
    // secret formats anywhere else in the config (comments, other keys)
    const fmts = findSecretFormats(w.text).filter(m => !m.review);
    for (const m of fmts) {
      const line = w.text.slice(0, m.start).split('\n').length;
      if (out.some(o => o.line === line)) continue;
      out.push({
        rule: 'CF001',
        project: p.root,
        file: w.file,
        line,
        evidence: `${m.label} in ${w.file}: [REDACTED:${m.type}]`,
        anchor: `fmt:${m.type}:${line}`,
        status: 'confirmed',
        severity: 'critical',
        title: `${m.label} written in the wrangler config`,
      });
    }
    return out;
  },
};
