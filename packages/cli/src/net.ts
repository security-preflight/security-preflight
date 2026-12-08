// Network for the CLI and the gate: a small fetch-shaped client over node:https with one keep-alive agent and a close()
// that destroys the agent and every request in flight, so the process can end by itself right after (no process.exit(),
// which can crash Node on Windows after network use). Only package names and versions are sent (public registries, OSV,
// deps.dev). IPv4 first: some machines have broken IPv6.
//
// Proxies: on Node 24.5 and later the agent reads HTTPS_PROXY / HTTP_PROXY / NO_PROXY (and the lower-case forms) through
// the documented `proxyEnv` agent option. Older Node versions ignore the option and connect directly.
// SECURITY_PREFLIGHT_NET_ORIGIN (tests only) sends every request to that origin instead, as /<original host><path>.
import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import { PRODUCT } from '../../core/src/product';
import type { FetchLike } from '../../core/src/deps/types';

try {
  dns.setDefaultResultOrder('ipv4first');
} catch {
  /* older Node */
}

const MAX_BODY = 48 * 1024 * 1024;

export interface Transport {
  fetch: FetchLike;
  /** Destroy the agent and every request in flight; later requests fail at once. Safe to call twice. */
  close(): void;
  readonly closed: boolean;
  inFlight(): number;
}

function abortError(signal: AbortSignal | undefined): Error {
  const r = signal?.reason;
  if (r instanceof Error) return r;
  return Object.assign(new Error('aborted'), { name: 'AbortError' });
}

export function createTransport(opts: { maxSockets?: number } = {}): Transport {
  const agentOpts: Record<string, unknown> = {
    keepAlive: true,
    maxSockets: opts.maxSockets ?? 8,
    proxyEnv: process.env,
  };
  const httpsAgent = new https.Agent(agentOpts as https.AgentOptions);
  const httpAgent = new http.Agent(agentOpts as http.AgentOptions);
  const live = new Set<http.ClientRequest>();
  let closed = false;
  const redirect = process.env.SECURITY_PREFLIGHT_NET_ORIGIN || '';

  const fetch: FetchLike = (url, init) =>
    new Promise((resolve, reject) => {
      if (closed) {
        reject(Object.assign(new Error('network closed'), { name: 'AbortError' }));
        return;
      }
      if (init?.signal?.aborted) {
        reject(abortError(init.signal));
        return;
      }
      let target: URL;
      try {
        target = new URL(url);
        // tests: the original host becomes the first path segment, so one local server can stand in for every service
        if (redirect) {
          const o = new URL(redirect);
          target = new URL('/' + target.host + target.pathname + target.search, o);
        }
      } catch (e) {
        reject(e);
        return;
      }
      const isHttps = target.protocol === 'https:';
      if (!isHttps && target.protocol !== 'http:') {
        reject(new Error('unsupported protocol'));
        return;
      }
      const headers: Record<string, string> = {
        'user-agent': `${PRODUCT.name}/${PRODUCT.version}`,
        accept: 'application/json',
        ...(init?.headers ?? {}),
      };
      const body = init?.body;
      if (body !== undefined) headers['content-length'] = String(Buffer.byteLength(body));
      const req = (isHttps ? https : http).request(target, {
        method: init?.method ?? 'GET',
        headers,
        agent: isHttps ? httpsAgent : httpAgent,
      });
      live.add(req);
      let settled = false;
      const done = () => {
        live.delete(req);
        init?.signal?.removeEventListener('abort', onAbort);
      };
      const fail = (e: Error) => {
        if (settled) return;
        settled = true;
        done();
        reject(e);
      };
      const onAbort = () => {
        fail(abortError(init?.signal));
        req.destroy();
      };
      init?.signal?.addEventListener('abort', onAbort, { once: true });
      req.on('error', e => fail(e));
      req.on('response', res => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => {
          size += c.length;
          if (size > MAX_BODY) {
            fail(new Error('response too large'));
            req.destroy();
            return;
          }
          chunks.push(c);
        });
        res.on('error', e => fail(e));
        res.on('aborted', () => fail(new Error('response aborted')));
        res.on('end', () => {
          if (settled) return;
          settled = true;
          done();
          const text = Buffer.concat(chunks).toString('utf8');
          const status = res.statusCode ?? 0;
          resolve({ status, ok: status >= 200 && status < 300, text: async () => text });
        });
      });
      if (body !== undefined) req.write(body);
      req.end();
    });

  return {
    fetch,
    get closed() {
      return closed;
    },
    inFlight: () => live.size,
    close() {
      if (closed) return;
      closed = true;
      for (const r of live) {
        try {
          r.destroy(Object.assign(new Error('network closed'), { name: 'AbortError' }));
        } catch {
          /* gone */
        }
      }
      live.clear();
      httpsAgent.destroy();
      httpAgent.destroy();
    },
  };
}

let shared: Transport | null = null;

/** The process-wide transport for CLI commands; closeNetwork() ends it when the command is done. */
export function transport(): Transport {
  if (!shared || shared.closed) shared = createTransport();
  return shared;
}

export const nodeFetch: FetchLike = (url, init) => transport().fetch(url, init);

export function closeNetwork(): void {
  shared?.close();
  shared = null;
}
