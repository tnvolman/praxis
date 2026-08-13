/**
 * Mediating HTTP proxy.
 *
 * Every outbound request from a skill or agent goes through here. Its job is to
 * make server-side request forgery structurally hard, because an agent that
 * fetches attacker-supplied URLs is an SSRF engine by default.
 *
 * The defences, in the order they matter:
 *
 *   1. SCHEME       https only. `file://`, `gopher://`, `ftp://` are refused.
 *   2. DNS PINNING  The hostname is resolved ONCE; every resolved address is
 *                   checked; then the request connects to that pinned IP with
 *                   the original Host/SNI. Without pinning, a name that passes
 *                   validation can resolve to 169.254.169.254 on the second
 *                   lookup -- classic DNS rebinding, and the reason a
 *                   "block private IPs" check on the URL string alone is
 *                   security theatre.
 *   3. IP RANGES    Loopback, link-local (cloud metadata), RFC1918, CGNAT,
 *                   multicast, and IPv6 equivalents including v4-mapped forms.
 *   4. REDIRECTS    Followed manually; each hop is re-validated from scratch.
 *                   An allowed host redirecting to 127.0.0.1 is the standard
 *                   bypass.
 *   5. LIMITS       Response size, total time, redirect depth, and a per-session
 *                   byte budget enforced while streaming, not after.
 *
 * The firewall still runs above this: a request may be perfectly safe from an
 * SSRF standpoint and still be denied because the payload's labels may not
 * leave the device.
 */

import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { request as httpsRequest } from 'node:https';
import type { LabelSet } from '../../kernel/src/labels.js';
import type { EgressFirewall } from '../../kernel/src/firewall/egress.js';
import { EffectDenied } from '../../kernel/src/errors.js';

export interface HttpPolicy {
  /**
   * Which firewall sink this proxy egresses through.
   *
   * Configurable so the agent's own fetch tool and the channel transports are
   * genuinely separate at the firewall, each with its own host allowlist and its
   * own label rules — rather than sharing one sink and therefore one grant.
   */
  readonly sinkId: string;
  /** Exact hostnames. Empty means "nothing" -- this never defaults to open. */
  readonly allowHosts: readonly string[];
  readonly maxRedirects: number;
  readonly maxBytes: number;
  readonly timeoutMs: number;
  readonly allowedMethods: readonly string[];
  /** Only for a loopback test server. Never true in production config. */
  readonly allowPrivateAddresses: boolean;
  /**
   * Additional PEM trust anchor.
   *
   * ADDS a root, it does not disable verification: `rejectUnauthorized` stays
   * true throughout. Needed for a self-hosted endpoint with a private CA, a
   * corporate TLS-inspecting proxy, or a loopback test server. A flag that
   * turned verification off would be a different and much worse thing.
   */
  readonly caCertPem?: string | undefined;
}

export const DEFAULT_HTTP_POLICY: HttpPolicy = {
  sinkId: 'net:proxy',
  allowHosts: [],
  maxRedirects: 3,
  maxBytes: 8 * 1024 * 1024,
  timeoutMs: 20_000,
  allowedMethods: ['GET', 'HEAD', 'POST'],
  allowPrivateAddresses: false,
};

export interface FetchRequest {
  readonly url: string;
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly sessionId: string;
  readonly labels: LabelSet;
}

export interface FetchResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly finalUrl: string;
  readonly bytes: number;
  readonly redirects: readonly string[];
}

export class SsrfBlocked extends EffectDenied {
  constructor(reason: string, readonly target: string) {
    super(`SSRF guard: ${reason}`, 'firewall');
  }
}

/**
 * Address classification. Returns a reason string when the address must not be
 * contacted, or null when it is acceptable.
 */
export function classifyAddress(ip: string): string | null {
  const v = isIP(ip);
  if (v === 0) return `'${ip}' is not a valid IP address`;

  if (v === 4) return classifyV4(ip);

  const lower = ip.toLowerCase();

  // IPv4-mapped and IPv4-compatible forms smuggle v4 addresses past a v6-only
  // check: ::ffff:127.0.0.1 is loopback wearing a v6 costume.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return classifyV4(mapped[1]!);
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (mappedHex) {
    const a = parseInt(mappedHex[1]!, 16), b = parseInt(mappedHex[2]!, 16);
    return classifyV4([a >> 8, a & 255, b >> 8, b & 255].join('.'));
  }

  if (lower === '::1') return 'IPv6 loopback';
  if (lower === '::') return 'IPv6 unspecified address';
  if (/^f[cd][0-9a-f]{2}:/.test(lower)) return 'IPv6 unique local address (fc00::/7)';
  if (/^fe[89ab][0-9a-f]:/.test(lower)) return 'IPv6 link-local (fe80::/10)';
  if (/^ff[0-9a-f]{2}:/.test(lower)) return 'IPv6 multicast';
  if (lower.startsWith('64:ff9b:')) return 'NAT64 prefix may reach private IPv4 space';
  if (lower.startsWith('2002:')) return '6to4 prefix may reach private IPv4 space';

  return null;
}

function classifyV4(ip: string): string | null {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return `'${ip}' is not a valid IPv4 address`;
  }
  const [a, b] = p as [number, number, number, number];

  if (a === 0) return 'unspecified/this-network (0.0.0.0/8)';
  if (a === 10) return 'RFC1918 private (10.0.0.0/8)';
  if (a === 127) return 'loopback (127.0.0.0/8)';
  if (a === 169 && b === 254) return 'link-local — cloud instance metadata (169.254.0.0/16)';
  if (a === 172 && b >= 16 && b <= 31) return 'RFC1918 private (172.16.0.0/12)';
  if (a === 192 && b === 168) return 'RFC1918 private (192.168.0.0/16)';
  if (a === 192 && b === 0) return 'IETF protocol assignments (192.0.0.0/24)';
  if (a === 100 && b >= 64 && b <= 127) return 'carrier-grade NAT (100.64.0.0/10)';
  if (a >= 224 && a <= 239) return 'multicast (224.0.0.0/4)';
  if (a >= 240) return 'reserved (240.0.0.0/4)';
  if (a === 198 && (b === 18 || b === 19)) return 'benchmarking (198.18.0.0/15)';

  return null;
}

/**
 * Firewall/ledger purpose for an HTTP call.
 *
 * Must never include credentials. Telegram (and similar bot APIs) put the token
 * in a path segment `/bot<token>/`; a denial that logged the raw pathname would
 * persist that secret in the trajectory ledger.
 */
export function httpEgressPurpose(method: string, url: URL): string {
  const path = url.pathname.replace(/\/bot[^/]+\//gi, '/bot<redacted>/');
  return `${method} ${url.hostname}${path}`;
}

export class HttpProxy {
  constructor(
    private readonly firewall: EgressFirewall,
    private readonly policy: HttpPolicy = DEFAULT_HTTP_POLICY,
  ) {}

  async fetch(req: FetchRequest): Promise<FetchResponse> {
    const method = (req.method ?? 'GET').toUpperCase();
    if (!this.policy.allowedMethods.includes(method)) {
      throw new SsrfBlocked(`method ${method} is not permitted`, req.url);
    }

    const redirects: string[] = [];
    let current = req.url;
    const deadline = Date.now() + this.policy.timeoutMs;

    for (let hop = 0; hop <= this.policy.maxRedirects; hop++) {
      const { url, pinnedIp, family } = await this.validate(current, req);

      // The firewall decides whether this PAYLOAD may reach this HOST. Separate
      // question from whether the host is safe to contact at all.
      this.firewall.enforce({
        sinkId: this.policy.sinkId,
        host: url.hostname,
        labels: req.labels,
        byteEstimate: (req.body?.length ?? 0),
        taskId: req.sessionId,
        purpose: httpEgressPurpose(method, url),
      });

      const res = await this.send({
        url, pinnedIp, family, method: hop === 0 ? method : 'GET',
        headers: req.headers ?? {},
        body: hop === 0 ? req.body : undefined,
        deadline,
      });

      const location = res.headers['location'];
      if (res.status >= 300 && res.status < 400 && location) {
        if (hop === this.policy.maxRedirects) {
          throw new SsrfBlocked(`exceeded ${this.policy.maxRedirects} redirects`, req.url);
        }
        redirects.push(current);
        // Re-validated from scratch on the next iteration: an allowed host
        // redirecting to 169.254.169.254 gets caught here, not waved through.
        current = new URL(location, url).toString();
        continue;
      }

      return {
        status: res.status, headers: res.headers, body: res.body,
        finalUrl: url.toString(), bytes: res.bytes, redirects,
      };
    }

    throw new SsrfBlocked('redirect loop', req.url);
  }

  /** Scheme, host allowlist, DNS resolution, and address classification. */
  private async validate(raw: string, req: FetchRequest): Promise<{
    url: URL; pinnedIp: string; family: 4 | 6;
  }> {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new SsrfBlocked('malformed URL', raw);
    }

    if (url.protocol !== 'https:') {
      throw new SsrfBlocked(`scheme '${url.protocol}' refused; https only`, raw);
    }
    if (url.username || url.password) {
      throw new SsrfBlocked('credentials embedded in the URL are refused', raw);
    }

    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!this.policy.allowHosts.some((h) => h.toLowerCase() === host)) {
      throw new SsrfBlocked(
        `host '${host}' is not in the session's allowlist ` +
          `[${this.policy.allowHosts.join(', ') || '(empty)'}]`, raw);
    }

    // A literal IP in the URL skips DNS but not classification.
    if (isIP(host)) {
      const bad = classifyAddress(host);
      if (bad && !this.policy.allowPrivateAddresses) throw new SsrfBlocked(bad, raw);
      return { url, pinnedIp: host, family: isIP(host) === 6 ? 6 : 4 };
    }

    let addrs: Array<{ address: string; family: number }>;
    try {
      addrs = await lookup(host, { all: true, verbatim: true });
    } catch (e) {
      throw new SsrfBlocked(`DNS resolution failed for '${host}': ${String(e)}`, raw);
    }
    if (addrs.length === 0) throw new SsrfBlocked(`'${host}' resolved to no addresses`, raw);

    // EVERY resolved address must be acceptable. A name resolving to one public
    // and one private address is a rebinding attempt, not a partial success.
    for (const a of addrs) {
      const bad = classifyAddress(a.address);
      if (bad && !this.policy.allowPrivateAddresses) {
        throw new SsrfBlocked(`'${host}' resolves to ${a.address}: ${bad}`, raw);
      }
    }

    const chosen = addrs[0]!;
    void req;
    return { url, pinnedIp: chosen.address, family: chosen.family === 6 ? 6 : 4 };
  }

  /**
   * Connect to the PINNED address while presenting the original hostname for
   * SNI, TLS verification, and the Host header. This is what makes the DNS
   * check meaningful: no second lookup happens between validation and connect.
   */
  private send(args: {
    url: URL; pinnedIp: string; family: 4 | 6;
    method: string; headers: Record<string, string>;
    body: string | undefined; deadline: number;
  }): Promise<{ status: number; headers: Record<string, string>; body: string; bytes: number }> {
    const { url, pinnedIp, method, headers, body, deadline } = args;

    return new Promise((resolvePromise, rejectPromise) => {
      const timeoutMs = Math.max(1, deadline - Date.now());

      const safeHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(headers)) {
        const lower = k.toLowerCase();
        // Hop-by-hop and identity headers are the caller's to request, not to forge.
        if (['host', 'connection', 'content-length', 'transfer-encoding',
             'authorization', 'cookie'].includes(lower)) continue;
        safeHeaders[k] = v;
      }
      safeHeaders['host'] = url.host;
      safeHeaders['accept-encoding'] = 'identity';
      safeHeaders['user-agent'] = safeHeaders['user-agent'] ?? 'praxis/0.9 (+mediated)';
      if (body !== undefined) {
        safeHeaders['content-length'] = String(Buffer.byteLength(body));
      }

      const req = httpsRequest({
        host: pinnedIp,
        servername: url.hostname,   // SNI + certificate validation use the NAME
        port: url.port ? Number(url.port) : 443,
        path: url.pathname + url.search,
        method,
        headers: safeHeaders,
        timeout: timeoutMs,
        // Never relaxed. An extra CA may be supplied, but the chain is always
        // verified against it.
        rejectUnauthorized: true,
        ...(this.policy.caCertPem ? { ca: this.policy.caCertPem } : {}),
        // No automatic redirect following: each hop must be re-validated.
      }, (res) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        let aborted = false;

        res.on('data', (c: Buffer) => {
          bytes += c.length;
          // Enforced DURING the stream: checking Content-Length afterwards lets
          // a lying server stream unbounded data into memory first.
          if (bytes > this.policy.maxBytes) {
            aborted = true;
            res.destroy();
            rejectPromise(new SsrfBlocked(
              `response exceeded ${this.policy.maxBytes} bytes`, url.toString()));
            return;
          }
          chunks.push(c);
        });

        res.on('end', () => {
          if (aborted) return;
          const h: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            h[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
          }
          resolvePromise({
            status: res.statusCode ?? 0, headers: h,
            body: Buffer.concat(chunks).toString('utf8'), bytes,
          });
        });

        res.on('error', rejectPromise);
      });

      req.on('timeout', () => {
        req.destroy();
        rejectPromise(new SsrfBlocked(`request timed out after ${this.policy.timeoutMs}ms`, url.toString()));
      });
      req.on('error', (e) => rejectPromise(new SsrfBlocked(`transport error: ${e.message}`, url.toString())));

      if (body !== undefined) req.write(body);
      req.end();
    });
  }
}
