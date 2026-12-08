import type { ScanContext, RawFinding } from '../../context';
import type { Project } from '../../project/detect';
import type { RouteInfo } from '../../surface/types';
import { routeId } from '../../surface/index';
import { routeText, THROTTLE, trustsClient, throttled } from '../helpers';

export const AI_PROVIDERS = new Set([
  'openai',
  'anthropic',
  'google',
  'groq',
  'deepseek',
  'mistral',
  'ai-gateway',
  'workers-ai',
  'fal',
  'elevenlabs',
  'replicate',
  'openrouter',
  'together',
  'moonshot',
  'xai',
  'cohere',
  'perplexity',
  'fireworks',
  'ai-sdk',
]);

export function costFindings(
  ctx: ScanContext,
  p: Project,
  routes: RouteInfo[],
  rule: string,
  pick: (r: RouteInfo) => string[],
  label: string,
): RawFinding[] {
  const out: RawFinding[] = [];
  for (const r of routes) {
    if (r.guard.status !== 'none_found' && !trustsClient(r)) continue;
    if (throttled(r)) continue;
    const hit = pick(r);
    if (!hit.length) continue;
    if (THROTTLE.test(routeText(ctx, r))) continue;
    const ev = r.effectEvidence[hit[0]] ?? { file: r.file, line: r.line };
    out.push({
      rule,
      project: p.root,
      file: r.file,
      line: r.line,
      evidence: `${r.method} ${r.path} ${label} ${hit.map(h => h.replace('paid_api:', '')).join(', ')} (seen at ${ev.file}:${ev.line}); no guard${trustsClient(r) ? ' (identity from a client header)' : ''}, no rate limit`,
      anchor: `${r.method} ${r.path}`,
      status: 'needs_review',
      surface: [routeId(r)],
    });
  }
  return out;
}
