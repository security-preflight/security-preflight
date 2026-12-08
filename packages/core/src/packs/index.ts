// Generated list of packs and rules. Add a rule: create its file, then add it here.
import type { Pack, Rule } from './types';
import { AI001 } from './universal/AI001';
import { AI002 } from './universal/AI002';
import { AI003 } from './universal/AI003';
import { AUTH001 } from './universal/AUTH001';
import { AUTH002 } from './universal/AUTH002';
import { AUTH003 } from './universal/AUTH003';
import { AUTH004 } from './universal/AUTH004';
import { AUTH005 } from './universal/AUTH005';
import { AUTH006 } from './universal/AUTH006';
import { AUTH007 } from './universal/AUTH007';
import { AUTH008 } from './universal/AUTH008';
import { AUTH009 } from './universal/AUTH009';
import { AUTH010 } from './universal/AUTH010';
import { AUTH011 } from './universal/AUTH011';
import { COST001 } from './universal/COST001';
import { COST002 } from './universal/COST002';
import { COST003 } from './universal/COST003';
import { COST004 } from './universal/COST004';
import { DATA001 } from './universal/DATA001';
import { DATA002 } from './universal/DATA002';
import { DATA003 } from './universal/DATA003';
import { DATA004 } from './universal/DATA004';
import { DATA005 } from './universal/DATA005';
import { INJ001 } from './universal/INJ001';
import { INJ002 } from './universal/INJ002';
import { INJ003 } from './universal/INJ003';
import { INJ004 } from './universal/INJ004';
import { INJ005 } from './universal/INJ005';
import { INJ006 } from './universal/INJ006';
import { INJ007 } from './universal/INJ007';
import { PAY001 } from './universal/PAY001';
import { PAY002 } from './universal/PAY002';
import { PAY003 } from './universal/PAY003';
import { PAY004 } from './universal/PAY004';
import { SEC001 } from './universal/SEC001';
import { SEC002 } from './universal/SEC002';
import { SEC003 } from './universal/SEC003';
import { SEC004 } from './universal/SEC004';
import { SEC005 } from './universal/SEC005';
import { SEC006 } from './universal/SEC006';
import { WEB001 } from './universal/WEB001';
import { WEB002 } from './universal/WEB002';
import { WEB003 } from './universal/WEB003';
import { WEB004 } from './universal/WEB004';
import { WEB005 } from './universal/WEB005';
import { CF001 } from './cloudflare/CF001';
import { CF002 } from './cloudflare/CF002';
import { CF003 } from './cloudflare/CF003';
import { CF004 } from './cloudflare/CF004';
import { CF005 } from './cloudflare/CF005';
import { CF006 } from './cloudflare/CF006';
import { CF007 } from './cloudflare/CF007';
import { CF008 } from './cloudflare/CF008';
import { CF009 } from './cloudflare/CF009';
import { CF010 } from './cloudflare/CF010';
import { CF011 } from './cloudflare/CF011';
import { CF012 } from './cloudflare/CF012';
import { CF013 } from './cloudflare/CF013';
import { CF014 } from './cloudflare/CF014';
import { CF015 } from './cloudflare/CF015';
import { DEP001 } from './deps/DEP001';
import { DEP002 } from './deps/DEP002';
import { DEP003 } from './deps/DEP003';
import { DEP004 } from './deps/DEP004';
import { DEP005 } from './deps/DEP005';
import { DEP006 } from './deps/DEP006';
import { DEP007 } from './deps/DEP007';
import { DEP008 } from './deps/DEP008';
import { DEP009 } from './deps/DEP009';
import { DEP010 } from './deps/DEP010';
import { DEP011 } from './deps/DEP011';

export const UNIVERSAL_RULES: Rule[] = [
  SEC001,
  SEC002,
  SEC003,
  SEC004,
  SEC005,
  SEC006,
  AUTH001,
  AUTH002,
  AUTH003,
  AUTH004,
  AUTH005,
  AUTH006,
  AUTH007,
  AUTH008,
  AUTH009,
  AUTH010,
  AUTH011,
  INJ001,
  INJ002,
  INJ003,
  INJ004,
  INJ005,
  INJ006,
  INJ007,
  WEB001,
  WEB002,
  WEB003,
  WEB004,
  WEB005,
  DATA001,
  DATA002,
  DATA003,
  DATA004,
  DATA005,
  PAY001,
  PAY002,
  PAY003,
  PAY004,
  COST001,
  COST002,
  COST003,
  COST004,
  AI001,
  AI002,
  AI003,
];
export const CLOUDFLARE_RULES: Rule[] = [
  CF001,
  CF002,
  CF003,
  CF004,
  CF005,
  CF006,
  CF007,
  CF008,
  CF009,
  CF010,
  CF011,
  CF012,
  CF013,
  CF014,
  CF015,
];

export const DEP_RULES: Rule[] = [
  DEP001,
  DEP002,
  DEP003,
  DEP004,
  DEP005,
  DEP006,
  DEP007,
  DEP008,
  DEP009,
  DEP010,
  DEP011,
];

export const PACKS: Pack[] = [
  { id: 'universal', detect: () => true, rules: UNIVERSAL_RULES },
  { id: 'cloudflare', detect: p => !!p.wrangler, rules: CLOUDFLARE_RULES },
  {
    id: 'deps',
    detect: p => p.files.some(f => /(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile)$/.test(f)),
    rules: DEP_RULES,
  },
];

export const ALL_RULES: Rule[] = [...UNIVERSAL_RULES, ...CLOUDFLARE_RULES, ...DEP_RULES];

export function ruleById(id: string): Rule | undefined {
  return ALL_RULES.find(r => r.id === id.toUpperCase());
}
