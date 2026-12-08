// Redirected Wrangler configuration: .wrangler/deploy/config.json points at the config a build generated.
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { FIXTURES, NOW, loadFixture, scanFixture } from './support/fixtures';

describe('redirected deploy config', () => {
  const dir = path.join(FIXTURES, 'projects', 'redirected-config');
  it('follows .wrangler/deploy/config.json and judges the deployed config', () => {
    const { report, all } = scanFixture(dir);
    expect(report.projects[0].config).toBe('wrangler.jsonc');
    expect(report.projects[0].deployed_config).toBe('dist/server/wrangler.json');
    // the deployed assets folder is dist/client: dist/server/.dev.vars is not uploaded
    expect(all.filter(f => f.rule === 'CF003')).toEqual([]);
  });
  it('without the redirect, the user config publishes dist/server/.dev.vars', () => {
    const l = loadFixture(dir);
    const files = { ...l.files };
    delete files['.wrangler/deploy/config.json'];
    const { report, all } = scan(new MemorySource(files, 'noredirect'), { now: NOW, config: null });
    expect(report.projects[0].deployed_config).toBeUndefined();
    expect(all.some(f => f.rule === 'CF003' && /\.dev\.vars/.test(f.evidence))).toBe(true);
  });
});
