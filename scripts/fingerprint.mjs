// Hash of the engine and CLI sources: cached parse facts and results are valid only for the same fingerprint.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

export function engineFingerprint(root = '.') {
  const h = createHash('sha1');
  const walk = d => {
    for (const e of readdirSync(d).sort()) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|json)$/.test(e)) {
        h.update(relative(root, p).split('\\').join('/'));
        h.update('\0');
        h.update(readFileSync(p));
        h.update('\0');
      }
    }
  };
  walk(join(root, 'packages/core/src'));
  walk(join(root, 'packages/cli/src'));
  return h.digest('hex').slice(0, 16);
}

export function fingerprintDefine(root = '.') {
  return { __ENGINE_FINGERPRINT__: JSON.stringify(engineFingerprint(root)) };
}
