import type { ScanContext, RawFinding } from '../context';
import type { Project } from '../project/detect';
import type { ReviewQuestion, Severity } from '../schema/types';
import type { RouteInfo } from '../surface/types';
import type { DepData } from '../deps/types';

export interface RuleDocs {
  why: string;
  fix: string;
  steps?: string[];
  verify: string;
  bad: string;
  good: string;
  refs: string[];
}

export interface RuleEnv {
  routes: RouteInfo[];
  /** Results of other rules already run in this project (for CF015-like dependencies). */
  priorFindings: RawFinding[];
  /** Dependency data for DEP rules (null when the dependency check did not run). */
  deps: DepData | null;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  pack: 'universal' | 'cloudflare' | 'deps';
  experimental?: boolean;
  /** Why it is experimental. */
  note?: string;
  docs: RuleDocs;
  review?: ReviewQuestion;
  /** Applies to secret scanning of every file, not only deployed code. */
  allFiles?: boolean;
  run(ctx: ScanContext, project: Project, env: RuleEnv): RawFinding[];
}

export interface Pack {
  id: string;
  detect(project: Project): boolean;
  rules: Rule[];
}
