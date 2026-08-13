/**
 * The gateway: local control plane.
 *
 * A loopback HTTP daemon that fronts the kernel. Every request except GET
 * /health passes the rebinding guard. GET /health and GET /ui are
 * unauthenticated (they disclose nothing secret). Every other route requires
 * a bearer token, and every state-changing route requires a role.
 *
 * Routes:
 *   GET  /health                 unauthenticated liveness (no data disclosed)
 *   GET  /status                 kernel, channels, sessions, scheduler
 *   GET  /doctor                 diagnostics with actionable remedies
 *   GET  /config                 effective config (secrets redacted)
 *   POST /config/apply           apply a staged widening (owner)
 *   GET  /sessions               live sessions
 *   POST /sessions/:id/close     close one (operator)
 *   GET  /events                 SSE stream for the Control UI
 *   POST /chat                   post a webchat message
 *   GET  /channels               adapter health
 *   GET  /jobs                   scheduled jobs and next fire times
 *   POST /jobs/:id/run           fire one now (operator)
 *   POST /jobs/:id/enable        enable/disable (operator)
 *   POST /pair                   mint a pairing code (owner)
 *   POST /pair/redeem            redeem a code for a device token
 *   GET  /devices                paired devices
 *   POST /devices/:id/revoke     revoke one (owner)
 *   POST /panic                  freeze all effectors (operator)
 *   POST /unpanic                resume (owner)
 *   GET  /ui                     Control UI HTML shell (unauthenticated)
 */

import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http';
import { Authenticator, AuthError, type AuthContext } from './auth.js';
import type { ConfigStore, PraxisConfig } from './config.js';
import { renderControlUi } from './ui.js';

export interface GatewayDeps {
  readonly configStore: ConfigStore;
  readonly auth: Authenticator;
  readonly status: () => Promise<Record<string, unknown>>;
  readonly doctor: () => Promise<DoctorReport>;
  readonly sessions: {
    list: () => unknown[];
    close: (id: string, reason: string) => void;
  };
  readonly channels: {
    health: () => Promise<Array<{ id: string; kind: string; ok: boolean; detail: string }>>;
    postWebchat: (text: string, principalRef: string) => Promise<void>;
    subscribe: (res: ServerResponse, principalRef: string, lastEventId: number) => string;
  };
  readonly jobs: {
    list: () => Array<Record<string, unknown>>;
    runNow: (id: string) => Promise<void>;
    setEnabled: (id: string, enabled: boolean) => void;
  };
  readonly panic: (on: boolean, by: string, reason: string) => void;
}

export interface DoctorCheck {
  readonly name: string;
  readonly status: 'ok' | 'warn' | 'fail';
  readonly detail: string;
  /** What the operator should actually do. A diagnostic without one is noise. */
  readonly remedy?: string;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly checks: readonly DoctorCheck[];
  readonly generatedAt: number;
}

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  // The control plane is not a website; nothing here should be framed, sniffed,
  // or referenced cross-origin.
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
} as const;

export class Gateway {
  private server: Server | null = null;
  private startedAt = 0;

  constructor(private readonly deps: GatewayDeps) {}

  async listen(): Promise<{ host: string; port: number }> {
    const cfg = this.deps.configStore.get();
    this.server = createServer((req, res) => { void this.handle(req, res); });

    // Slowloris guards. A local daemon still gets hit by a buggy script.
    this.server.headersTimeout = 10_000;
    this.server.requestTimeout = 60_000;
    this.server.keepAliveTimeout = 30_000;

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(cfg.gateway.port, cfg.gateway.host, () => resolve());
    });

    this.startedAt = Date.now();
    return { host: cfg.gateway.host, port: cfg.gateway.port };
  }

  async close(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((r) => this.server!.close(() => r()));
    this.server = null;
  }

  get address(): { port: number } | null {
    const a = this.server?.address();
    return a && typeof a === 'object' ? { port: a.port } : null;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const cfg = this.deps.configStore.get();

    try {
      // Liveness is deliberately unauthenticated but discloses nothing: a
      // process manager needs it before a token exists.
      if (path === '/health' && req.method === 'GET') {
        return this.json(res, 200, { ok: true, uptimeMs: Date.now() - this.startedAt });
      }

      /*
       * Device enrolment is the one authenticated-by-something-else route: a
       * device being paired has no token yet, which is the entire point. It is
       * still behind the rebinding guard, and the pairing code itself is the
       * credential -- single-use, short-lived, owner-minted, and rate limited.
       */
      if (path === '/pair/redeem' && req.method === 'POST') {
        this.deps.auth.assertNotRebound(req);
        const body = await this.readJson(req, cfg);
        const d = this.deps.auth.redeemPairingCode(
          String(body['code'] ?? ''), String(body['deviceName'] ?? 'unnamed device'));
        // Returned exactly once; only its hash is retained.
        return this.json(res, 200, d);
      }

      /*
       * Control UI HTML shell. The launcher puts the token in the URL hash
       * (`/ui#token=…`), which the browser never sends to the server. The page
       * reads it, strips the fragment, and attaches Authorization: Bearer on
       * subsequent API calls. That bootstrap only works if the shell itself
       * is served without a Bearer requirement. Same class as /health: no
       * secrets in the document. The rebinding guard still applies.
       */
      if (path === '/ui' && req.method === 'GET') {
        this.deps.auth.assertNotRebound(req);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8',
                             'x-content-type-options': 'nosniff',
                             'content-security-policy':
                               "default-src 'none'; style-src 'unsafe-inline'; " +
                               "script-src 'unsafe-inline'; connect-src 'self'",
                             'cache-control': 'no-store' });
        res.end(renderControlUi());
        return;
      }

      // Everything else: rebinding guard, then token.
      const ctx = this.deps.auth.authenticate(req);

      switch (`${req.method} ${path}`) {
        case 'GET /status':
          return this.json(res, 200, await this.deps.status());

        case 'GET /doctor':
          return this.json(res, 200, await this.deps.doctor());

        case 'GET /config':
          return this.json(res, 200, {
            effective: redact(cfg),
            staged: this.deps.configStore.staged ? redact(this.deps.configStore.staged) : null,
            path: this.deps.configStore.path,
          });

        case 'POST /config/apply': {
          this.deps.auth.requireRole(ctx, 'owner');
          const r = this.deps.configStore.applyStaged(ctx.deviceId);
          return this.json(res, r.applied ? 200 : 409, r);
        }

        case 'GET /sessions':
          return this.json(res, 200, { sessions: this.deps.sessions.list() });

        case 'GET /channels':
          return this.json(res, 200, { channels: await this.deps.channels.health() });

        case 'GET /jobs':
          return this.json(res, 200, { jobs: this.deps.jobs.list() });

        case 'GET /devices':
          return this.json(res, 200, { devices: this.deps.auth.listDevices(),
                                       pending: this.deps.auth.pendingPairings() });

        case 'POST /pair': {
          this.deps.auth.requireRole(ctx, 'owner');
          const body = await this.readJson(req, cfg);
          const role = (body['role'] as 'operator' | 'observer' | undefined) ?? 'operator';
          const p = this.deps.auth.createPairingCode(role);
          return this.json(res, 200, { code: p.code, expiresAt: p.expiresAt, role: p.role });
        }

        case 'POST /chat': {
          this.deps.auth.requireRole(ctx, 'operator');
          const body = await this.readJson(req, cfg);
          const text = String(body['text'] ?? '');
          if (!text.trim()) return this.json(res, 400, { error: 'text is required' });
          await this.deps.channels.postWebchat(text, `webchat:${ctx.deviceId}`);
          return this.json(res, 202, { accepted: true });
        }

        case 'POST /panic': {
          this.deps.auth.requireRole(ctx, 'operator');
          const body = await this.readJson(req, cfg);
          this.deps.panic(true, ctx.deviceId, String(body['reason'] ?? 'operator request'));
          return this.json(res, 200, { frozen: true });
        }

        case 'POST /unpanic': {
          this.deps.auth.requireRole(ctx, 'owner');
          this.deps.panic(false, ctx.deviceId, 'operator resumed');
          return this.json(res, 200, { frozen: false });
        }

        case 'GET /events': {
          const last = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0);
          this.deps.channels.subscribe(res, `webchat:${ctx.deviceId}`, Number.isFinite(last) ? last : 0);
          return;   // response stays open
        }

        default:
          break;
      }

      // Parameterised routes.
      let m: RegExpExecArray | null;

      if (req.method === 'POST' && (m = /^\/sessions\/([\w-]+)\/close$/.exec(path))) {
        this.deps.auth.requireRole(ctx, 'operator');
        this.deps.sessions.close(m[1]!, `closed via gateway by ${ctx.deviceId}`);
        return this.json(res, 200, { closed: m[1] });
      }

      if (req.method === 'POST' && (m = /^\/jobs\/([\w.-]+)\/run$/.exec(path))) {
        this.deps.auth.requireRole(ctx, 'operator');
        await this.deps.jobs.runNow(m[1]!);
        return this.json(res, 202, { fired: m[1] });
      }

      if (req.method === 'POST' && (m = /^\/jobs\/([\w.-]+)\/enable$/.exec(path))) {
        this.deps.auth.requireRole(ctx, 'operator');
        const body = await this.readJson(req, cfg);
        this.deps.jobs.setEnabled(m[1]!, body['enabled'] !== false);
        return this.json(res, 200, { job: m[1], enabled: body['enabled'] !== false });
      }

      if (req.method === 'POST' && (m = /^\/devices\/([\w-]+)\/revoke$/.exec(path))) {
        this.deps.auth.requireRole(ctx, 'owner');
        const ok = this.deps.auth.revoke(m[1]!);
        return this.json(res, ok ? 200 : 404, { revoked: ok });
      }

      return this.json(res, 404, { error: `no route for ${req.method} ${path}` });

    } catch (e) {
      if (e instanceof AuthError) {
        // WWW-Authenticate tells a client how to fix it without leaking whether
        // the token merely had the wrong value.
        const headers: Record<string, string> = { ...JSON_HEADERS };
        if (e.status === 401) headers['www-authenticate'] = 'Bearer realm="praxis"';
        res.writeHead(e.status, headers);
        res.end(JSON.stringify({ error: e.message, code: e.code }));
        return;
      }
      const detail = e instanceof Error ? e.message : String(e);
      return this.json(res, 500, { error: 'internal error', detail });
    }
  }

  private json(res: ServerResponse, status: number, body: unknown): void {
    const text = JSON.stringify(body, null, 2);
    res.writeHead(status, { ...JSON_HEADERS, 'content-length': Buffer.byteLength(text) });
    res.end(text);
  }

  /** Read a JSON body with a hard cap, enforced as bytes arrive. */
  private readJson(req: IncomingMessage, cfg: PraxisConfig): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let overflowed = false;
      req.on('data', (c: Buffer) => {
        if (overflowed) return;
        size += c.length;
        if (size > cfg.gateway.maxBodyBytes) {
          // Stop buffering immediately, but let the request finish so a real
          // 413 reaches the client. Destroying the socket here would surface as
          // an opaque transport error and tell the caller nothing.
          overflowed = true;
          chunks.length = 0;
          reject(new AuthError(
            `request body exceeds ${cfg.gateway.maxBodyBytes} bytes`, 413, 'too_large'));
          req.resume();
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (overflowed) return;
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) { resolve({}); return; }
        try { resolve(JSON.parse(raw) as Record<string, unknown>); }
        catch { reject(new AuthError('body is not valid JSON', 400, 'bad_json')); }
      });
      req.on('error', reject);
    });
  }
}

/**
 * Redact anything that names a secret before it leaves the process.
 * The gateway shows which credential a channel USES, never its value.
 */
export function redact(cfg: PraxisConfig): Record<string, unknown> {
  return {
    ...cfg,
    channels: cfg.channels.map((c) => ({
      ...c,
      credentialRef: c.credentialRef ? `${c.credentialRef} (resolved at runtime)` : null,
    })),
  };
}
