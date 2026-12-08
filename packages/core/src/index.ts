// Public API of the engine. No Node-only APIs here: files come through FileSource.
export { PRODUCT } from './product';
export * from './schema/types';
export {
  scan,
  loadConfig,
  severityAtLeast,
  enabledRules,
  type ScanOptions,
  type PreflightConfig,
  type Baseline,
  type IgnoreEntry,
  type ScanResult,
} from './engine';
export { MemorySource, type FileSource } from './project/source';
export { ALL_RULES, PACKS, ruleById } from './packs/index';
export type { Rule } from './packs/types';
export { redact } from './util/secrets';
export { formatText, formatMarkdown, formatSarif, formatMap } from './report/format';
