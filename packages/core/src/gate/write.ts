// Write guard: looks only at the new text of a file write. Denies a confirmed secret unless the target is a
// git-ignored secrets file; asks the person about edits that weaken the gate. No parser, no other rules.

import { PRODUCT } from '../product';
import { plural } from '../util/plural';
import { findSecretFormats } from '../util/secrets';
import { clean, makeDecision, pass, q } from './messages';
import type { GateDecision } from './types';

/** Where secrets belong: env files and key files (they must be git-ignored). */
export const SECRET_TARGET =
  /(^|[\\/])(\.(env|dev\.vars)(\.[\w.-]+)?|\.?secrets\.(json|ya?ml|toml)|[^\\/]+\.(pem|key|p8|p12|pfx)|credentials\.json)$/i;
const EXAMPLE_FILE = /\.(example|sample|template|defaults?|dist|schema)$/i;
const MAX_TEXT = 4 * 1024 * 1024;

/** Documentation and test values that match a format but are not credentials. */
export function looksFake(v: string): boolean {
  return (
    /example|fake|dummy|sample|placeholder|test|xxxx|0{8,}|1234567|abcdef|your[_-]?key|redacted|changeme/i.test(v) ||
    /^(.)\1{8,}$/.test(v.replace(/^[a-z]+_/i, ''))
  );
}

export interface WriteFacts {
  /** Is the target ignored by git? Called only when a secret is found in a secrets file; null when git cannot tell. */
  isIgnored(file: string): Promise<boolean | null> | boolean | null;
}

function base(p: string): string {
  return (
    p
      .replace(/[\\/]+$/, '')
      .split(/[\\/]/)
      .pop() ?? p
  );
}

export function isOurFile(file: string): boolean {
  const f = file.replace(/\\/g, '/');
  return base(f) === PRODUCT.configFile || new RegExp(`(^|/)${PRODUCT.projectDir.replace('.', '\\.')}(/|$)`).test(f);
}

export async function writeGuard(file: string, texts: string[], facts: WriteFacts): Promise<GateDecision> {
  const name = clean(file, 160);
  // weakening: our config, the baseline folder, inline ignore markers
  const marker = texts.some(t => typeof t === 'string' && t.includes(PRODUCT.ignoreComment));
  if (isOurFile(file) || marker) {
    const what = isOurFile(file)
      ? `an edit to ${q(name)}, which controls what ${PRODUCT.displayName} reports`
      : `new text with an inline ${PRODUCT.ignoreComment} marker in ${q(name)}`;
    return makeDecision(
      'weaken',
      'ask',
      [
        `Security Preflight: ${what}. Dismissing or suppressing findings requires the developer's approval.`,
        `To answer a finding, prefer: ${PRODUCT.cliName} resolve <id> --dismiss "<what makes it safe>".`,
      ],
      `Security Preflight: the agent wants to change what the security check reports (${isOurFile(file) ? base(name) : 'inline ignore'}). Allow?`,
    );
  }
  const hits: Array<{ label: string; type: string; line: number }> = [];
  for (const t of texts) {
    if (typeof t !== 'string' || !t) continue;
    const text = t.length > MAX_TEXT ? t.slice(0, MAX_TEXT) : t;
    for (const m of findSecretFormats(text)) {
      if (m.review || looksFake(m.value)) continue;
      let line = 1;
      for (let i = 0; i < m.start; i++) if (text.charCodeAt(i) === 10) line++;
      hits.push({ label: m.label, type: m.type, line });
      if (hits.length >= 5) break;
    }
  }
  if (!hits.length) return pass('write');
  if (SECRET_TARGET.test(file) && !EXAMPLE_FILE.test(file)) {
    const ignored = await facts.isIgnored(file);
    if (ignored === true) return pass('write');
    const why =
      ignored === false ? 'is not ignored by git' : 'is not in a git repository, so nothing keeps it out of one';
    return makeDecision(
      'write',
      'deny',
      [
        `Security Preflight blocked this write: ${hits[0].label} (${hits[0].type}) in ${q(name)}, which ${why}.`,
        `Add the file to .gitignore first (then write it again), or keep the value in the platform's secret store.`,
      ],
      `Security Preflight blocked a secret written to ${base(name)} (${why}).`,
    );
  }
  const first = hits[0];
  return makeDecision(
    'write',
    'deny',
    [
      `Security Preflight blocked this write: it puts a ${first.label} (${first.type}) into ${q(name)} at line ${first.line} of the new text${hits.length > 1 ? `, and ${plural(hits.length - 1, 'more secret')}` : ''}.`,
      `Secrets do not belong in source or config files. Store the value in a git-ignored env file (.env, .dev.vars) or the platform's secret store (for Workers: wrangler secret put NAME), and read it from the environment (env.NAME, process.env.NAME).`,
      `If the key was real, treat it as exposed and rotate it.`,
    ],
    `Security Preflight blocked a ${first.label} written into ${base(name)}.`,
  );
}
