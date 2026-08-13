/**
 * Gateway authentication.
 *
 * The control plane can do anything the agent can do, so it is defended as if it
 * were an SSH daemon rather than a dev server.
 *
 *   BIND        loopback only, enforced at config load.
 *   TOKEN       256-bit, stored 0600, compared in constant time.
 *   REBINDING   loopback binding alone is not enough: any web page you visit can
 *               issue requests to 127.0.0.1. A DNS name resolving to 127.0.0.1
 *               defeats the browser's same-origin protections for simple
 *               requests. So the Host header must be a literal loopback address,
 *               and Origin must be on a strict allowlist.
 *   CSRF        state-changing routes require the bearer token in a header,
 *               which a cross-origin form post cannot set.
 *   PAIRING     a device is enrolled with a short-lived, single-use, rate-
 *               limited code that the user reads off the trusted terminal.
 */

import { randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { writeFileSync, readFileSync, existsSync, chmodSync, mkdirSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { homedir } from 'node:os';
import type { IncomingMessage } from 'node:http';

export class AuthError extends Error {
  override readonly name = 'AuthError';
  constructor(message: string, readonly status: number, readonly code: string) { super(message); }
}

export type DeviceRole = 'owner' | 'operator' | 'observer';

export interface Device {
  readonly id: string;
  readonly name: string;
  readonly role: DeviceRole;
  readonly tokenHash: string;
  readonly createdAt: number;
  lastSeenAt: number;
  revokedAt: number | null;
}

const LOOPBACK_HOSTS = new Set([
  '127.0.0.1', '[::1]', '::1', 'localhost',
  '127.0.0.1:0', // port stripped before comparison; placeholder for clarity
]);

export function expandHome(p: string): string {
  return p.startsWith('~/') ? resolve(homedir(), p.slice(2)) : p;
}

/** Load or create the root gateway token. 0600, refuses to use a loose file. */
export function loadOrCreateToken(tokenFile: string): string {
  const path = expandHome(tokenFile);
  if (existsSync(path)) {
    const st = statSync(path);
    // A world-readable token file is the same as no token at all.
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
      throw new AuthError(
        `token file ${path} is readable by other users (mode ${(st.mode & 0o777).toString(8)}); ` +
        `run: chmod 600 ${path}`, 500, 'insecure_token_file');
    }
    const t = readFileSync(path, 'utf8').trim();
    if (t.length >= 32) return t;
  }
  const token = randomBytes(32).toString('base64url');
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, token + '\n', { mode: 0o600 });
  chmodSync(path, 0o600);
  return token;
}

export function hashToken(t: string): string {
  return createHash('sha256').update(t).digest('base64url');
}

function constantTimeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a), bb = Buffer.from(b);
  if (ba.length !== bb.length) {
    // Still burn a comparison so length is not learnable from timing.
    timingSafeEqual(ba, ba);
    return false;
  }
  return timingSafeEqual(ba, bb);
}

export interface PairingCode {
  readonly code: string;
  readonly expiresAt: number;
  readonly role: DeviceRole;
  used: boolean;
}

export interface AuthContext {
  readonly deviceId: string;
  readonly role: DeviceRole;
  readonly name: string;
}

export class Authenticator {
  private readonly devices = new Map<string, Device>();
  private readonly pairings = new Map<string, PairingCode>();
  private failures: Array<{ at: number }> = [];

  constructor(
    private readonly rootToken: string,
    private readonly allowedOrigins: readonly string[] = [],
    private readonly opts = { pairingTtlMs: 5 * 60_000, maxFailuresPerMinute: 10 },
  ) {
    this.devices.set('root', {
      id: 'root', name: 'local root token', role: 'owner',
      tokenHash: hashToken(rootToken), createdAt: Date.now(), lastSeenAt: 0, revokedAt: null,
    });
  }

  /**
   * Reject requests whose Host header is not a literal loopback address.
   *
   * This is the DNS-rebinding defence. `http://evil.example` resolving to
   * 127.0.0.1 reaches a loopback-bound server with `Host: evil.example`; the
   * browser considers it same-origin with the attacker's page, so its own
   * protections do not help. Requiring a literal IP means an attacker must
   * already control DNS *and* forge a Host header, which a browser will not do.
   */
  assertNotRebound(req: IncomingMessage): void {
    const host = (req.headers.host ?? '').toLowerCase();
    const bare = host.replace(/:\d+$/, '');
    if (!LOOPBACK_HOSTS.has(bare) && !LOOPBACK_HOSTS.has(host)) {
      throw new AuthError(
        `Host header '${host || '<missing>'}' is not a loopback literal. ` +
        `Refusing to serve: this pattern is how DNS rebinding reaches a local daemon.`,
        421, 'bad_host');
    }

    const origin = req.headers.origin;
    if (origin !== undefined) {
      const ok = this.allowedOrigins.includes(origin) ||
        /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(origin);
      if (!ok) {
        throw new AuthError(`Origin '${origin}' is not permitted`, 403, 'bad_origin');
      }
    }
  }

  /**
   * Authenticate a bearer token. Required in a HEADER, never a query parameter:
   * query strings end up in logs, browser history, and Referer.
   */
  authenticate(req: IncomingMessage): AuthContext {
    this.assertNotRebound(req);
    this.checkRateLimit();

    const header = req.headers.authorization ?? '';
    const m = /^Bearer\s+(.+)$/i.exec(header);
    if (!m) {
      this.recordFailure();
      throw new AuthError('missing Authorization: Bearer <token>', 401, 'no_token');
    }
    const presented = m[1]!.trim();
    const presentedHash = hashToken(presented);

    for (const d of this.devices.values()) {
      if (d.revokedAt !== null) continue;
      if (constantTimeEqual(d.tokenHash, presentedHash)) {
        d.lastSeenAt = Date.now();
        return { deviceId: d.id, role: d.role, name: d.name };
      }
    }

    this.recordFailure();
    throw new AuthError('invalid token', 401, 'bad_token');
  }

  requireRole(ctx: AuthContext, min: DeviceRole): void {
    const rank: Record<DeviceRole, number> = { observer: 0, operator: 1, owner: 2 };
    if (rank[ctx.role] < rank[min]) {
      throw new AuthError(
        `role '${ctx.role}' is insufficient; '${min}' required`, 403, 'insufficient_role');
    }
  }

  // ---- pairing ----------------------------------------------------------

  /**
   * Issue a pairing code. Short, human-readable, single-use, short-lived.
   * The user reads it from the terminal where the daemon runs, which is the
   * out-of-band channel that makes this safe.
   */
  createPairingCode(role: DeviceRole = 'operator'): PairingCode {
    this.sweepPairings();
    // Ambiguous glyphs removed: no 0/O, 1/I/L.
    const alphabet = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
    const raw = Array.from(randomBytes(8)).map((b) => alphabet[b % alphabet.length]).join('');
    const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
    const p: PairingCode = { code, expiresAt: Date.now() + this.opts.pairingTtlMs, role, used: false };
    this.pairings.set(code, p);
    return p;
  }

  /** Redeem a code for a device token. Single use, and consumed even on failure. */
  redeemPairingCode(code: string, deviceName: string): { deviceId: string; token: string; role: DeviceRole } {
    this.sweepPairings();
    this.checkRateLimit();

    const normalized = code.trim().toUpperCase();
    const p = this.pairings.get(normalized);
    if (!p) { this.recordFailure(); throw new AuthError('unknown pairing code', 401, 'bad_code'); }
    if (p.used) { this.recordFailure(); throw new AuthError('pairing code already used', 401, 'code_used'); }
    if (Date.now() > p.expiresAt) {
      this.pairings.delete(normalized);
      throw new AuthError('pairing code expired', 401, 'code_expired');
    }

    p.used = true;
    this.pairings.delete(normalized);

    const token = randomBytes(32).toString('base64url');
    const id = `dev_${randomBytes(6).toString('hex')}`;
    this.devices.set(id, {
      id, name: deviceName.slice(0, 64), role: p.role, tokenHash: hashToken(token),
      createdAt: Date.now(), lastSeenAt: Date.now(), revokedAt: null,
    });
    return { deviceId: id, token, role: p.role };
  }

  revoke(deviceId: string): boolean {
    const d = this.devices.get(deviceId);
    if (!d || d.id === 'root') return false;
    d.revokedAt = Date.now();
    return true;
  }

  listDevices(): Array<Omit<Device, 'tokenHash'>> {
    return [...this.devices.values()].map(({ tokenHash, ...rest }) => { void tokenHash; return rest; });
  }

  pendingPairings(): Array<{ code: string; expiresAt: number; role: DeviceRole }> {
    this.sweepPairings();
    return [...this.pairings.values()]
      .filter((p) => !p.used)
      .map((p) => ({ code: p.code, expiresAt: p.expiresAt, role: p.role }));
  }

  private sweepPairings(now = Date.now()): void {
    for (const [k, p] of this.pairings) if (p.used || now > p.expiresAt) this.pairings.delete(k);
  }

  /** Global failure throttle: makes online token guessing pointless. */
  private checkRateLimit(): void {
    const cutoff = Date.now() - 60_000;
    this.failures = this.failures.filter((f) => f.at > cutoff);
    if (this.failures.length >= this.opts.maxFailuresPerMinute) {
      throw new AuthError(
        `too many failed authentication attempts; retry in a minute`, 429, 'rate_limited');
    }
  }

  private recordFailure(): void { this.failures.push({ at: Date.now() }); }
}
