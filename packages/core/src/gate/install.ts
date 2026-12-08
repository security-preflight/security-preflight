// Install gate judgement. Pure: the CLI gathers registry data (cache first, under a
// deadline) and calls this.

import { PRODUCT } from '../product';
import type { DepData, DepDecl } from '../deps/types';
import { factKey } from '../deps/types';
import {
  judgeDecl,
  testNameKind,
  TEST_LABEL,
  NEW_VERSION_HOURS,
  INSTALL_SCRIPT_DOWNLOADS,
  type DepHit,
} from '../deps/judge';
import { compareVersions } from '../deps/score';
import { plural } from '../util/plural';
import { clean, makeDecision, pass, q } from './messages';
import type { Action, GateDecision } from './types';

export type InstallAction = Extract<Action, { kind: 'install' | 'run_remote' }>;

export interface NamedPackage {
  decl: DepDecl;
  explicitVersion: boolean;
  action: InstallAction;
  /** A runner (npx, dlx, bunx) of a package the project already has: the installed copy runs. Malware only. */
  installed?: boolean;
}

export interface InstallInput {
  named: NamedPackage[];
  /** Specs that are not registry packages (git, URL, tarball): reported, never blocked. */
  offRegistry: Array<{ raw: string; source: string }>;
  data: DepData | null;
  /** Lockfile entries pinned to a known malicious version (manifest installs). */
  lockMalware: Array<{ name: string; version: string; ids: string[]; file: string }>;
  /** For DEP004 "new version": the newest version older than the release cooldown, per `eco:name`. */
  olderVersion: Record<string, string | null>;
  /** The new version runs an install script the previous version (olderVersion) did not have, per `eco:name`. */
  addsInstallScript?: Record<string, boolean>;
  /** Rule-level suppressions from the project config (never DEP001, DEP002, DEP010 here). */
  suppressed: Set<string>;
  what: string;
  now: Date;
}

const NEVER_SUPPRESSED = new Set(['DEP001', 'DEP002', 'DEP010']);
const ASKS = new Set(['DEP004', 'DEP005', 'DEP006', 'DEP009', 'DEP011']);

export function judgeInstall(inp: InstallInput): GateDecision {
  const deny: string[] = [];
  const ask: string[] = [];
  const askUser: string[] = [];
  const note: string[] = [];
  const pkgs: GateDecision['packages'] = [];
  const reg = (d: DepDecl) => (d.ecosystem === 'npm' ? 'npm' : 'PyPI');
  for (const m of inp.lockMalware)
    deny.push(
      `- ${clean(m.name, 80)}@${clean(m.version, 40)} (${clean(m.file, 60)}): a known malicious version (${m.ids
        .slice(0, 2)
        .map(x => clean(x, 40))
        .join(', ')}). Remove it from the lockfile before installing.`,
    );
  const seen = new Set<string>();
  let testDenies = 0;
  for (const { decl: d, explicitVersion, action, installed } of inp.named) {
    const key = `${d.ecosystem}:${d.name}@${d.version ?? ''}`;
    if (seen.has(key) || d.privateRegistry) continue;
    seen.add(key);
    const test = testNameKind(d.name);
    if (test) {
      // a built-in test name, answered without the network, labelled in every message
      testDenies++;
      deny.push(
        `- ${clean(d.name, 80)}: ${test === 'missing' ? `does not exist on ${reg(d)}` : 'a known malicious package'} (${TEST_LABEL}).`,
      );
      pkgs.push({
        ecosystem: d.ecosystem,
        name: d.name,
        version: d.version,
        verdict: 'block',
        rules: [test === 'missing' ? 'DEP001' : 'DEP002'],
      });
      continue;
    }
    if (!inp.data) continue;
    // an install that switches install scripts off (or Bun, which runs no dependency scripts unless trusted) is not asked about them
    const scriptsOff = (action.kind === 'install' && action.ignoreScripts) || /^bun\b/.test(action.manager);
    let hits: DepHit[] = judgeDecl(d, inp.data, inp.now)
      .filter(h => NEVER_SUPPRESSED.has(h.rule) || !inp.suppressed.has(h.rule))
      .filter(h => !(h.rule === 'DEP006' && scriptsOff));
    // the project's own copy runs: only malware in that version counts, never its release age
    if (installed) hits = hits.filter(h => h.rule === 'DEP002');
    const f = inp.data.facts[factKey(d.ecosystem, d.name)];
    const fk = factKey(d.ecosystem, d.name);
    const name = clean(d.name, 80) + (d.version ? '@' + clean(d.version, 40) : '');
    const lookedUp = !!f && f.status !== 'error';
    let verdict = lookedUp ? 'ok' : 'unknown';
    const closest = (h: DepHit) =>
      h.closest && h.closest !== d.name ? ` Closest real package: ${clean(h.closest, 80)}.` : '';
    const blockHit =
      hits.find(h => h.rule === 'DEP002') ??
      hits.find(h => (h.rule === 'DEP001' || h.rule === 'DEP010') && h.status === 'confirmed');
    if (blockHit) {
      verdict = 'block';
      if (blockHit.rule === 'DEP002')
        deny.push(`- ${name}: a known malicious package (${clean(blockHit.reason, 140)}).${closest(blockHit)}`);
      else if (blockHit.rule === 'DEP001')
        deny.push(
          `- ${name}: does not exist on ${reg(d)}: likely a hallucinated package name. An attacker can register it and run code at install (slopsquatting).${closest(blockHit)}`,
        );
      else deny.push(`- ${name}: ${clean(blockHit.title, 100)}. ${clean(blockHit.reason, 160)}.${closest(blockHit)}`);
    } else {
      const crit = hits.find(h => h.rule === 'DEP003' && h.severity === 'critical');
      const fixed = crit?.advisories
        ?.map(a => a.fixed)
        .filter((x): x is string => !!x)
        .sort((a, b) => compareVersions(b, a))[0];
      if (crit && explicitVersion && fixed) {
        verdict = 'block';
        deny.push(`- ${name}: ${clean(crit.title, 120)}. Install ${clean(fixed, 40)} or later instead.`);
      } else {
        const asks = hits.filter(h => ASKS.has(h.rule) || (h.rule === 'DEP010' && h.status === 'needs_review'));
        const older = inp.olderVersion[fk] ?? null;
        const newVersion = asks.find(h => h.rule === 'DEP004' && h.kind === 'new_version');
        const others = asks.filter(h => h !== newVersion);
        const fewDownloads = typeof f?.weeklyDownloads === 'number' && f.weeklyDownloads < INSTALL_SCRIPT_DOWNLOADS;
        const addsScript = !!inp.addsInstallScript?.[fk];
        const cooldown = older
          ? ` The newest version past the ${NEW_VERSION_HOURS}-hour release cooldown is ${clean(older, 40)}: install ${clean(d.name, 80)}@${clean(older, 40)}, or wait.`
          : ` Install an older version, or wait.`;
        if (newVersion && !others.length && !fewDownloads && !addsScript) {
          // a newly published version of an established package, with no other signal: a note, not a question
          if (verdict === 'ok') verdict = 'caution';
          note.push(
            `- ${name}: ${clean(newVersion.title, 120)}. Versions younger than ${NEW_VERSION_HOURS} hours are held back (a release cooldown).${cooldown}`,
          );
        } else if (asks.length) {
          verdict = 'caution';
          for (const h of asks) {
            let extra = '';
            let reason = clean(h.reason, 160);
            if (h.rule === 'DEP004' && h.kind === 'new_version') {
              reason = `Versions younger than ${NEW_VERSION_HOURS} hours are held back (a release cooldown)`;
              extra =
                cooldown +
                (addsScript
                  ? ` It adds an install script that ${clean(older ?? 'the previous version', 40)} did not have.`
                  : '');
            }
            if (h.rule === 'DEP006') {
              reason = "Install scripts run with your user's rights on every install, before any code review";
              extra = ` Safer: ${scriptSwitch(action.manager, d.name)}.`;
            }
            ask.push(
              `- ${name}: ${clean(h.title, 120)}. ${reason.charAt(0).toUpperCase() + reason.slice(1)}.${extra}${h.rule === 'DEP005' || h.rule === 'DEP011' ? closest(h) : ''}`,
            );
          }
          askUser.push(`${name}: ${clean(asks[0].title, 90)}${addsScript ? ' (adds an install script)' : ''}`);
        }
        const vuln = hits.find(h => h.rule === 'DEP003');
        if (vuln && explicitVersion) {
          note.push(`- ${name}: ${clean(vuln.title, 120)}. ${clean(vuln.reason, 160)}.`);
          if (verdict === 'ok') verdict = 'caution';
        }
      }
    }
    pkgs.push({ ecosystem: d.ecosystem, name: d.name, version: d.version, verdict, rules: hits.map(h => h.rule) });
  }
  for (const o of inp.offRegistry.slice(0, 3))
    note.push(
      `- ${q(o.raw, 100)} is installed from ${o.source === 'git' ? 'a git repository' : o.source === 'url' ? 'a URL' : 'a local path'}, not from the registry: it was not checked.`,
    );
  const what = clean(inp.what, 100);
  if (deny.length) {
    const allTest = testDenies === deny.length;
    return makeDecision(
      'install',
      'deny',
      [
        `Security Preflight blocked: ${what}`,
        ...deny,
        ...ask,
        allTest
          ? `This was a test of the install check; the project has no finding.`
          : `Check names before installing: ${PRODUCT.cliName} packages npm:<name> pypi:<name>`,
      ],
      `Security Preflight blocked ${what}: ${plural(deny.length, 'package finding')}${allTest ? ' (test entry, not a real incident)' : ''}.`,
      { packages: pkgs },
    );
  }
  if (ask.length) {
    return makeDecision(
      'install',
      'ask',
      [`Security Preflight: ${what} requires the developer's approval:`, ...ask, ...note],
      [`Security Preflight: review before installing.`, ...askUser.slice(0, 2)],
      { packages: pkgs },
    );
  }
  if (note.length)
    return makeDecision('install', 'note', [`Security Preflight: ${what}`, ...note], '', { packages: pkgs });
  return pass('install', { packages: pkgs });
}

/** The documented switch that stops install scripts, for the manager in use. */
export function scriptSwitch(manager: string, name: string): string {
  const n = clean(name, 80);
  if (/^yarn/.test(manager)) return `yarn add ${n} --mode=skip-build (Yarn 2 and later) or --ignore-scripts (Yarn 1)`;
  if (/^pnpm/.test(manager)) return `pnpm add ${n} --ignore-scripts`;
  if (/^bun/.test(manager)) return `bun add ${n} --ignore-scripts`;
  return `npm install ${n} --ignore-scripts`;
}
