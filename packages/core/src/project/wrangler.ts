// Wrangler configuration: parse JSON, JSONC and TOML into one shape, with line numbers for keys.
import { parse as parseToml } from 'smol-toml';
import { stripJsonc } from '../util/jsonc';
export { stripJsonc };

export interface WranglerVar {
  name: string;
  value: unknown;
  line: number;
  env: string | null;
}
export interface WranglerBinding {
  type:
    | 'd1'
    | 'kv'
    | 'r2'
    | 'ai'
    | 'send_email'
    | 'durable_object'
    | 'queue'
    | 'browser'
    | 'ratelimit'
    | 'service'
    | 'other';
  binding: string;
  resource: string | null;
  env: string | null;
  line: number;
}

export interface WranglerConfig {
  file: string;
  format: 'json' | 'jsonc' | 'toml';
  raw: any;
  error?: string;
  name: string | null;
  main: string | null;
  compatibilityDate: string | null;
  workersDev: boolean | undefined;
  previewUrls: boolean | undefined;
  routes: Array<{ pattern: string; customDomain: boolean }>;
  assets: {
    directory: string;
    binding: string | null;
    runWorkerFirst: boolean | string[];
    notFound: string | null;
  } | null;
  pagesOutputDir: string | null;
  site: string | null;
  vars: WranglerVar[];
  bindings: WranglerBinding[];
  envs: Record<string, any>;
  observabilityLogs: boolean;
  text: string;
}

/** Strip comments and trailing commas from JSONC, keeping offsets (comments become spaces). */

function lineAt(text: string, idx: number): number {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Best-effort line of a key, searching after an optional anchor key. */
export function keyLine(text: string, key: string, after?: string, from = 0): number {
  let start = from;
  if (after) {
    const re0 = new RegExp(`(^|[\\s{,\\[."'])${escapeRe(after)}["']?\\s*[:=\\]]`, 'm');
    const m0 = re0.exec(text.slice(start));
    if (m0) start += m0.index;
  }
  const re = new RegExp(`(^|[\\s{,."'])${escapeRe(key)}["']?\\s*[:=]`, 'm');
  const m = re.exec(text.slice(start));
  if (!m) return 1;
  return lineAt(text, start + m.index + m[1].length);
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function arr(x: any): any[] {
  return Array.isArray(x) ? x : x ? [x] : [];
}

function collectBindings(raw: any, env: string | null, text: string, envOffset: number): WranglerBinding[] {
  const out: WranglerBinding[] = [];
  const add = (type: WranglerBinding['type'], binding: any, resource: any) => {
    if (typeof binding !== 'string') return;
    out.push({
      type,
      binding,
      resource: resource ? String(resource) : null,
      env,
      line: keyLine(text, binding, undefined, envOffset),
    });
  };
  for (const d of arr(raw.d1_databases)) add('d1', d.binding, d.database_id ?? d.database_name);
  for (const k of arr(raw.kv_namespaces)) add('kv', k.binding, k.id);
  for (const r of arr(raw.r2_buckets)) add('r2', r.binding, r.bucket_name);
  if (raw.ai?.binding) add('ai', raw.ai.binding, null);
  if (raw.browser?.binding) add('browser', raw.browser.binding, null);
  for (const s of arr(raw.send_email))
    add(
      'send_email',
      s.name ?? s.binding,
      s.destination_address ?? (s.allowed_destination_addresses ? 'allowlist' : null),
    );
  for (const d of arr(raw.durable_objects?.bindings)) add('durable_object', d.name, d.class_name);
  for (const q of arr(raw.queues?.producers)) add('queue', q.binding, q.queue);
  for (const r of arr(raw.ratelimits ?? raw.unsafe?.bindings?.filter?.((b: any) => b.type === 'ratelimit')))
    add('ratelimit', r.name, null);
  for (const s of arr(raw.services)) add('service', s.binding, s.service);
  return out;
}

export function parseWrangler(file: string, text: string): WranglerConfig {
  const format: WranglerConfig['format'] = file.endsWith('.toml') ? 'toml' : file.endsWith('.jsonc') ? 'jsonc' : 'json';
  const cfg: WranglerConfig = {
    file,
    format,
    raw: {},
    name: null,
    main: null,
    compatibilityDate: null,
    workersDev: undefined,
    previewUrls: undefined,
    routes: [],
    assets: null,
    pagesOutputDir: null,
    site: null,
    vars: [],
    bindings: [],
    envs: {},
    observabilityLogs: false,
    text,
  };
  let raw: any;
  try {
    const clean = text.replace(/^\uFEFF/, '');
    raw = format === 'toml' ? parseToml(clean) : JSON.parse(stripJsonc(clean));
    if (!raw || typeof raw !== 'object') throw new Error('not an object');
  } catch (e: any) {
    cfg.error = String(e?.message || e)
      .split('\n')[0]
      .slice(0, 200);
    return cfg;
  }
  cfg.raw = raw;
  cfg.name = typeof raw.name === 'string' ? raw.name : null;
  cfg.main = typeof raw.main === 'string' ? raw.main : null;
  cfg.compatibilityDate = typeof raw.compatibility_date === 'string' ? raw.compatibility_date : null;
  cfg.workersDev = typeof raw.workers_dev === 'boolean' ? raw.workers_dev : undefined;
  cfg.previewUrls = typeof raw.preview_urls === 'boolean' ? raw.preview_urls : undefined;
  for (const r of [...arr(raw.routes), ...arr(raw.route)]) {
    if (typeof r === 'string') cfg.routes.push({ pattern: r, customDomain: false });
    else if (r && typeof r.pattern === 'string')
      cfg.routes.push({ pattern: r.pattern, customDomain: !!r.custom_domain });
  }
  if (raw.assets && typeof raw.assets.directory === 'string') {
    cfg.assets = {
      directory: raw.assets.directory,
      binding: typeof raw.assets.binding === 'string' ? raw.assets.binding : null,
      runWorkerFirst: Array.isArray(raw.assets.run_worker_first)
        ? raw.assets.run_worker_first.map(String)
        : raw.assets.run_worker_first === true,
      notFound: typeof raw.assets.not_found_handling === 'string' ? raw.assets.not_found_handling : null,
    };
  }
  if (typeof raw.pages_build_output_dir === 'string') cfg.pagesOutputDir = raw.pages_build_output_dir;
  if (raw.site)
    cfg.site = typeof raw.site === 'string' ? raw.site : typeof raw.site.bucket === 'string' ? raw.site.bucket : null;
  const varsLineBase = (env: string | null) => {
    if (!env) return 0;
    const re = new RegExp(`env\\.${escapeRe(env)}[\\].]|"${escapeRe(env)}"\\s*:`);
    const m = re.exec(text);
    return m ? m.index : 0;
  };
  const addVars = (vars: any, env: string | null) => {
    if (!vars || typeof vars !== 'object') return;
    const base = varsLineBase(env);
    for (const [k, v] of Object.entries(vars))
      cfg.vars.push({ name: k, value: v, env, line: keyLine(text, k, 'vars', base) });
  };
  addVars(raw.vars, null);
  cfg.bindings.push(...collectBindings(raw, null, text, 0));
  if (raw.env && typeof raw.env === 'object') {
    for (const [name, e] of Object.entries<any>(raw.env)) {
      cfg.envs[name] = e;
      addVars(e?.vars, name);
      cfg.bindings.push(...collectBindings(e || {}, name, text, varsLineBase(name)));
    }
  }
  cfg.observabilityLogs = !!(
    raw.observability &&
    (raw.observability.enabled === true || raw.observability.logs?.enabled === true)
  );
  return cfg;
}

export const WRANGLER_FILES = ['wrangler.json', 'wrangler.jsonc', 'wrangler.toml'];
