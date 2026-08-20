/**
 * Live gateway tests.
 *
 * These boot the REAL daemon on a real loopback socket and drive it over HTTP.
 * Mocking the server here would test the mock: the whole point of the rebinding
 * and origin checks is how they behave against actual headers on an actual
 * connection, which a stubbed request object cannot demonstrate.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PraxisDaemon } from '../packages/runtime/src/daemon.js';
import { ConfigStore, diffConfig } from '../packages/gateway/src/config.js';
import { Authenticator, AuthError, loadOrCreateToken } from '../packages/gateway/src/auth.js';
import { chunkForTransport, verifyHmac, MessageDeduper, RateLimiter } from '../packages/channels/src/channel.js';
import { SlackAdapter, WhatsAppAdapter, TelegramAdapter, opaquePrincipal } from '../packages/channels/src/adapters.js';

let dir: string;
let daemon: PraxisDaemon;
let base: string;
let token: string;

const CONFIG = (dir: string, port: number) => `
version: 1
gateway:
  host: 127.0.0.1
  port: ${port}
  tokenFile: ${dir}/gateway.token
storage:
  dbPath: ${dir}/praxis.db
  trashDir: ${dir}/trash
policy:
  file: policy/default.policy.json
baselines:
  - name: chat-default
    resources: ["memory:*"]
    verbs: [read]
    labels: ["public:*", "personal:workspace"]
    budget: { usd: 0.5, toolCalls: 40, wallMs: 300000 }
    maxDepth: 2
  - name: cron-readonly
    resources: ["memory:*"]
    verbs: [read]
    labels: ["public:*"]
    budget: { usd: 0.1, toolCalls: 10, wallMs: 120000 }
    maxDepth: 1
channels:
  - id: webchat
    kind: webchat
    enabled: true
    baseline: chat-default
    unknownSenderPolicy: isolated
tools:
  fs:
    enabled: false
  http:
    enabled: false
jobs:
  - id: nightly
    name: Nightly summary
    cron: "0 0 3 * * *"
    baseline: cron-readonly
scheduler:
  tickMs: 60000
  heartbeatMs: 3600000
  dailyUsdCap: 1.0
models:
  allowRemote: false
`;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'praxis-gw-'));
  const port = 17000 + Math.floor(Math.random() * 2000);
  const cfgPath = join(dir, 'praxis.yaml');
  writeFileSync(cfgPath, CONFIG(dir, port));

  daemon = new PraxisDaemon({
    configPath: cfgPath,
    // Classifies, but declines prose — mirroring the heuristic fallback, so the
    // test exercises the "no model can compose" path the daemon really takes
    // when no model server is reachable.
    quarantineModel: {
      id: 'test',
      async extract({ untrusted, jsonSchema }) {
        const props = (jsonSchema as { properties?: Record<string, unknown> })?.properties ?? {};
        if ('reply' in props || 'summary' in props) return { json: {}, confidence: 0, costUsd: 0 };
        const t = String(untrusted);
        return {
          json: {
            intent: t.includes('?') ? 'question' : 'task',
            urgency: 'normal',
            needs_tools: false,
            topic: 'test topic',
          },
          confidence: 0.9, costUsd: 0,
        };
      },
    },
    approvals: { async request() { return { decision: 'granted', by: 'test' }; } },
  });

  const started = await daemon.start();
  base = `http://127.0.0.1:${started.port}`;
  token = started.token;
}, 30_000);

afterAll(async () => {
  await daemon?.stop();
  rmSync(dir, { recursive: true, force: true });
});

const call = (path: string, init: RequestInit = {}) =>
  fetch(base + path, {
    ...init,
    headers: { authorization: `Bearer ${token}`, ...(init.headers ?? {}) },
  });

// ===========================================================================
describe('gateway: authentication', () => {
// ===========================================================================

  it('serves /health without a token but discloses nothing', async () => {
    const r = await fetch(base + '/health');
    expect(r.status).toBe(200);
    const body = await r.json() as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(['ok', 'uptimeMs']);
  });

  it('serves the Control UI HTML shell without a Bearer token', async () => {
    // The launcher opens /ui#token=…; the fragment never reaches the server.
    // The shell must load unauthenticated so JS can read the hash and then
    // send Authorization: Bearer on API calls.
    const r = await fetch(base + '/ui');
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toMatch(/text\/html/);
    const html = await r.text();
    expect(html).toMatch(/<!doctype html>/i);
    expect(html).not.toContain(token);
    // Native EventSource cannot send Authorization; the shell uses fetch()
    // with Bearer and Last-Event-ID so GET /events stays authenticated.
    expect(html).not.toMatch(/new\s+EventSource\s*\(/);
    expect(html).toMatch(/last-event-id/);
    expect(html).toMatch(/text\/event-stream/);
    // Speaker identity is You / Praxis. Fragment kind (markdown) is not the agent.
    expect(html).toMatch(/function speakerLabel/);
    expect(html).toMatch(/return 'Praxis'/);
    expect(html).toMatch(/frag\('text', text, 'You'\)/);
    expect(html).toMatch(/speakerLabel\(f\.kind\)/);
    expect(html).not.toMatch(/f\.kind === 'text' \? '' : f\.kind\.replace/);
    expect(html).not.toMatch(/\.frag \.meta[^}]*text-transform:uppercase/);
  });

  it('rejects a request with no token', async () => {
    const r = await fetch(base + '/status');
    expect(r.status).toBe(401);
    expect(r.headers.get('www-authenticate')).toMatch(/Bearer/);
  });

  it('still requires a token on chat even though /ui does not', async () => {
    const r = await fetch(base + '/chat', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'hi' }),
    });
    expect(r.status).toBe(401);
  });

  it('rejects GET /events without a Bearer token', async () => {
    // Native EventSource cannot set Authorization; the Control UI must not
    // treat an unauthenticated stream as a supported path.
    const r = await fetch(base + '/events');
    expect(r.status).toBe(401);
    expect(r.headers.get('www-authenticate')).toMatch(/Bearer/);
    const body = await r.json() as { code: string };
    expect(body.code).toBe('no_token');
  });

  it('does NOT accept the token in a query string on /events', async () => {
    const r = await fetch(`${base}/events?token=${token}`);
    expect(r.status).toBe(401);
  });

  it('opens GET /events as text/event-stream when Bearer is present', async () => {
    const controller = new AbortController();
    const r = await fetch(base + '/events', {
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'text/event-stream',
        'last-event-id': '0',
      },
      signal: controller.signal,
    });
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toMatch(/text\/event-stream/);
    controller.abort();
  });

  it('rejects a wrong token', async () => {
    const r = await fetch(base + '/status', {
      headers: { authorization: 'Bearer ' + 'x'.repeat(43) },
    });
    expect(r.status).toBe(401);
  });

  it('does NOT accept the token in a query string', async () => {
    // Query strings leak into logs, history and Referer. Header only.
    const r = await fetch(`${base}/status?token=${token}`);
    expect(r.status).toBe(401);
  });

  it('accepts a valid token', async () => {
    const r = await call('/status');
    expect(r.status).toBe(200);
  });

  it('sets hardening headers on every response', async () => {
    const r = await call('/status');
    expect(r.headers.get('x-content-type-options')).toBe('nosniff');
    expect(r.headers.get('x-frame-options')).toBe('DENY');
    expect(r.headers.get('referrer-policy')).toBe('no-referrer');
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
});

// ===========================================================================
describe('gateway: DNS rebinding and origin', () => {
// ===========================================================================

  /**
   * `fetch` treats Host as a forbidden header and will not send a forged one, so
   * these speak raw HTTP. That is also closer to the real attack: the request
   * arrives on the wire with an attacker-controlled Host.
   */
  const rawRequest = (host: string, path = '/status'): Promise<{ status: number; body: string }> =>
    new Promise((resolve, reject) => {
      const { request } = require('node:http') as typeof import('node:http');
      const r = request({
        host: '127.0.0.1', port: Number(new URL(base).port), path, method: 'GET',
        headers: { host, authorization: `Bearer ${token}` },
        setHost: false,
      }, (res) => {
        let b = '';
        res.on('data', (c) => { b += c; });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: b }));
      });
      r.on('error', reject);
      r.end();
    });

  it('refuses a forged Host header', async () => {
    // The rebinding attack: a hostile page loads evil.example, which resolves to
    // 127.0.0.1. The browser sends Host: evil.example and treats the response as
    // same-origin with the attacker's page.
    const r = await rawRequest('evil.example');
    expect(r.status).toBe(421);
    const body = JSON.parse(r.body) as { code: string; error: string };
    expect(body.code).toBe('bad_host');
    expect(body.error).toMatch(/rebinding/i);
  });

  it('refuses a forged Host header on the unauthenticated /ui shell', async () => {
    const r = await rawRequest('evil.example', '/ui');
    expect(r.status).toBe(421);
    const body = JSON.parse(r.body) as { code: string };
    expect(body.code).toBe('bad_host');
  });

  it('accepts literal loopback Host values', async () => {
    for (const h of ['127.0.0.1', `127.0.0.1:${new URL(base).port}`]) {
      const r = await rawRequest(h);
      expect(r.status, h).toBe(200);
    }
  });

  it('refuses a cross-origin request', async () => {
    const r = await call('/status', { headers: { origin: 'https://evil.example' } });
    expect(r.status).toBe(403);
  });

  it('permits a loopback origin so the Control UI works', async () => {
    const r = await call('/status', { headers: { origin: `http://127.0.0.1:${new URL(base).port}` } });
    expect(r.status).toBe(200);
  });
});

// ===========================================================================
describe('gateway: routes', () => {
// ===========================================================================

  it('reports status with the pieces an operator needs', async () => {
    const s = await (await call('/status')).json() as Record<string, unknown>;
    for (const k of ['uptimeMs', 'ledgerSeq', 'sessions', 'outbox', 'scheduler', 'channels', 'frozen']) {
      expect(s, k).toHaveProperty(k);
    }
    expect(s['frozen']).toBe(false);
  });

  it('runs doctor and returns actionable remedies', async () => {
    const r = await (await call('/doctor')).json() as
      { ok: boolean; checks: Array<{ name: string; status: string; detail: string; remedy?: string }> };
    expect(r.checks.length).toBeGreaterThan(5);
    expect(r.checks.some((c) => c.name === 'ledger' && c.status === 'ok')).toBe(true);
    expect(r.checks.some((c) => c.name === 'gateway.bind' && c.status === 'ok')).toBe(true);
    // Every non-ok check must tell the operator what to do about it.
    for (const c of r.checks.filter((x) => x.status !== 'ok')) {
      expect(c.remedy, `${c.name} has no remedy`).toBeTruthy();
    }
  });

  it('redacts credential values from /config', async () => {
    const r = await (await call('/config')).json() as { effective: { channels: unknown[] } };
    expect(JSON.stringify(r.effective)).not.toMatch(/xoxb-|bot[0-9]{6,}|sk-[A-Za-z0-9]{20,}/);
  });

  it('lists jobs with their next fire time', async () => {
    const r = await (await call('/jobs')).json() as
      { jobs: Array<{ id: string; cron: string; next: string | null }> };
    const nightly = r.jobs.find((j) => j.id === 'nightly');
    expect(nightly).toBeDefined();
    expect(nightly!.next).toMatch(/T03:00:00/);
  });

  it('serves the Control UI under a restrictive CSP', async () => {
    // Bearer is optional for the shell; assert the unauthenticated path.
    const r = await fetch(base + '/ui');
    expect(r.status).toBe(200);
    const csp = r.headers.get('content-security-policy') ?? '';
    expect(csp).toMatch(/default-src 'none'/);
    expect(csp).toMatch(/connect-src 'self'/);
    const html = await r.text();
    // No third-party fetches: a local control plane must work offline.
    expect(html).not.toMatch(/https?:\/\/(?!127\.0\.0\.1)/);
  });

  it('404s an unknown route rather than falling through', async () => {
    expect((await call('/nope')).status).toBe(404);
  });

  it('rejects a body over the size cap', async () => {
    const r = await call('/chat', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'x'.repeat(2 * 1024 * 1024) }),
    });
    expect(r.status).toBe(413);
  });
});

// ===========================================================================
describe('gateway: end-to-end chat through quarantine', () => {
// ===========================================================================

  it('accepts a chat message and delivers a reply over SSE', async () => {
    const port = new URL(base).port;
    const controller = new AbortController();

    const streamed: Array<Record<string, unknown>> = [];
    const streaming = (async () => {
      const res = await fetch(`http://127.0.0.1:${port}/events`, {
        headers: { authorization: `Bearer ${token}`, accept: 'text/event-stream' },
        signal: controller.signal,
      });
      const reader = res.body!.getReader();
      const dec = new TextDecoder();
      let buf = '';
      while (streamed.length < 2) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        for (const block of buf.split('\n\n')) {
          const m = /^data: (.+)$/m.exec(block);
          if (m && block.includes('event: fragment')) {
            try { streamed.push(JSON.parse(m[1]!) as Record<string, unknown>); } catch { /* partial */ }
          }
        }
        buf = buf.slice(buf.lastIndexOf('\n\n') + 2);
      }
    })();

    await new Promise((r) => setTimeout(r, 200));

    const post = await call('/chat', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'What is the status of my project?' }),
    });
    expect(post.status).toBe(202);

    await Promise.race([streaming, new Promise((r) => setTimeout(r, 5000))]);
    controller.abort();

    expect(streamed.length).toBeGreaterThan(0);

    const bodies = streamed.map((f) => String(f['body'])).join(' ');
    // No model server is reachable in CI, so the turn loop must say so plainly
    // rather than shipping a reply assembled from pattern matching.
    expect(bodies).toMatch(/classified your message|no language model is reachable/i);
    // And it must not echo the user's untrusted text back as its own words.
    expect(bodies).not.toContain('status of my project');
  }, 15_000);

  it('records the message arrival WITHOUT its content in the ledger', async () => {
    const events = daemon.cortex.ledger.readKind('intent')
      .filter((e) => e.payload['op'] === 'inbound.received');
    expect(events.length).toBeGreaterThan(0);
    const payload = JSON.stringify(events[events.length - 1]!.payload);
    // Shape and size are recorded; the text is not.
    expect(payload).toMatch(/"bytes"/);
    expect(payload).not.toMatch(/status of my project/);
  });

  it('marks inbound content world_untrusted', async () => {
    const events = daemon.cortex.ledger.readKind('intent')
      .filter((e) => e.payload['op'] === 'inbound.received');
    expect(events[0]!.labels.provenance).toBe('world_untrusted');
    expect(events[0]!.labels.isTainted).toBe(true);
  });
});

// ===========================================================================
describe('gateway: pairing and roles', () => {
// ===========================================================================

  it('issues a readable single-use pairing code and redeems it once', async () => {
    const p = await (await call('/pair', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ role: 'operator' }),
    })).json() as { code: string; expiresAt: number };

    // No ambiguous glyphs: this gets read aloud off a terminal.
    expect(p.code).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
    expect(p.code).not.toMatch(/[01OIL]/);

    const redeem = await fetch(base + '/pair/redeem', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: p.code, deviceName: 'phone' }),
    });
    expect(redeem.status).toBe(200);
    const d = await redeem.json() as { token: string; deviceId: string; role: string };
    expect(d.token.length).toBeGreaterThan(30);
    expect(d.role).toBe('operator');

    // Second redemption of the same code must fail.
    const again = await fetch(base + '/pair/redeem', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: p.code, deviceName: 'attacker' }),
    });
    expect(again.status).toBe(401);
  });

  it('a paired operator token works but cannot perform owner-only actions', async () => {
    const p = await (await call('/pair', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ role: 'operator' }),
    })).json() as { code: string };
    const d = await (await fetch(base + '/pair/redeem', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: p.code, deviceName: 'laptop' }),
    })).json() as { token: string; deviceId: string };

    const asOperator = (path: string, init: RequestInit = {}) =>
      fetch(base + path, { ...init, headers: { authorization: `Bearer ${d.token}`, ...(init.headers ?? {}) } });

    expect((await asOperator('/status')).status).toBe(200);
    // Minting new pairing codes is owner-only: an operator cannot enrol devices.
    expect((await asOperator('/pair', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    })).status).toBe(403);

    // Revocation takes effect immediately.
    const rev = await call(`/devices/${d.deviceId}/revoke`, { method: 'POST' });
    expect(rev.status).toBe(200);
    expect((await asOperator('/status')).status).toBe(401);
  });

  it('throttles repeated authentication failures', async () => {
    const auth = new Authenticator('root-token-for-throttle-test', [], {
      pairingTtlMs: 60_000, maxFailuresPerMinute: 3,
    });
    const req = { headers: { host: '127.0.0.1', authorization: 'Bearer wrong' } } as never;
    for (let i = 0; i < 3; i++) expect(() => auth.authenticate(req)).toThrow(AuthError);
    try {
      auth.authenticate(req);
      expect.unreachable('should have been rate limited');
    } catch (e) {
      expect((e as AuthError).status).toBe(429);
    }
  });
});

// ===========================================================================
describe('gateway: panic', () => {
// ===========================================================================

  it('freezes every effector and can be resumed by an owner', async () => {
    expect((await call('/panic', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'test' }),
    })).status).toBe(200);

    const s = await (await call('/status')).json() as { frozen: boolean };
    expect(s.frozen).toBe(true);

    // While frozen, the firewall denies even a benign local sink.
    const v = daemon.firewall.check({
      sinkId: 'display:console', labels: daemon.cortex.ledger.readKind('intent')[0]!.labels,
      byteEstimate: 1, purpose: 'test',
    });
    expect(v.allow).toBe(false);

    expect((await call('/unpanic', { method: 'POST' })).status).toBe(200);
    const s2 = await (await call('/status')).json() as { frozen: boolean };
    expect(s2.frozen).toBe(false);
  });
});

// ===========================================================================
describe('config hot reload', () => {
// ===========================================================================

  const base = {
    version: 1 as const,
    baselines: [{ name: 'b', resources: ['memory:*'], verbs: ['read' as const],
                  labels: ['public:*'], budget: { usd: 1, toolCalls: 10, wallMs: 60_000 },
                  maxDepth: 1 }],
  };

  it('classifies added hosts and roots as widening', () => {
    const a = ConfigStore.fromObject({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com'] } } }).get();
    const b = ConfigStore.fromObject({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com', 'b.com'] } } }).get();
    const d = diffConfig(a, b);
    expect(d.widened.join()).toMatch(/allowHosts.*\+\[b\.com\]/);
    expect(d.narrowed).toHaveLength(0);
  });

  it('classifies removals as narrowing', () => {
    const a = ConfigStore.fromObject({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com', 'b.com'] } } }).get();
    const b = ConfigStore.fromObject({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com'] } } }).get();
    const d = diffConfig(a, b);
    expect(d.narrowed.join()).toMatch(/allowHosts.*-\[b\.com\]/);
    expect(d.widened).toHaveLength(0);
  });

  it('treats newly enabling a tool as widening', () => {
    const a = ConfigStore.fromObject({ ...base, tools: { shell: { enabled: false } } }).get();
    const b = ConfigStore.fromObject({ ...base, tools: { shell: { enabled: true, allowCommands: ['ls'] } } }).get();
    expect(diffConfig(a, b).widened.join()).toMatch(/tools\.shell: enabled/);
  });

  it('applies narrowing live but stages widening', () => {
    const dir2 = mkdtempSync(join(tmpdir(), 'praxis-cfg-'));
    const p = join(dir2, 'c.json');
    const write = (o: unknown) => writeFileSync(p, JSON.stringify(o));

    write({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com', 'b.com'] } } });
    const store = ConfigStore.load(p);

    // Pure narrowing: applied at once.
    write({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com'] } } });
    const r1 = store.reload();
    expect(r1?.applied).toBe(true);
    expect(store.get().tools.http.allowHosts).toEqual(['a.com']);

    // Widening: staged, running config untouched.
    write({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com', 'evil.com'] } } });
    const r2 = store.reload();
    expect(r2?.applied).toBe(false);
    expect(store.get().tools.http.allowHosts).toEqual(['a.com']);
    expect(store.staged).not.toBeNull();

    // Explicit approval applies it.
    store.applyStaged('user:test');
    expect(store.get().tools.http.allowHosts).toEqual(['a.com', 'evil.com']);

    rmSync(dir2, { recursive: true, force: true });
  });

  it('leaves the running config untouched when an edit is invalid', () => {
    const dir2 = mkdtempSync(join(tmpdir(), 'praxis-cfg2-'));
    const p = join(dir2, 'c.json');
    writeFileSync(p, JSON.stringify({ ...base, tools: { http: { enabled: true, allowHosts: ['a.com'] } } }));
    const store = ConfigStore.load(p);

    let errored = false;
    store.on('error', () => { errored = true; });
    writeFileSync(p, '{ this is not valid json');
    expect(store.reload()).toBeNull();
    expect(errored).toBe(true);
    expect(store.get().tools.http.allowHosts).toEqual(['a.com']);

    rmSync(dir2, { recursive: true, force: true });
  });

  it('refuses a non-loopback gateway bind at load time', () => {
    expect(() => ConfigStore.fromObject({ ...base, gateway: { host: '0.0.0.0' } }))
      .toThrow(/loopback/);
  });

  it('refuses a channel referencing an unknown baseline', () => {
    expect(() => ConfigStore.fromObject({
      ...base,
      channels: [{ id: 'tg', kind: 'telegram', baseline: 'does-not-exist' }],
    })).toThrow(/unknown baseline/);
  });

  it('creates a token file with 0600 and rejects a loose one', () => {
    const dir2 = mkdtempSync(join(tmpdir(), 'praxis-tok-'));
    const p = join(dir2, 'tok');
    const t = loadOrCreateToken(p);
    expect(t.length).toBeGreaterThan(30);
    expect(loadOrCreateToken(p)).toBe(t);   // stable across reads

    if (process.platform !== 'win32') {
      const { chmodSync } = require('node:fs') as typeof import('node:fs');
      chmodSync(p, 0o644);
      expect(() => loadOrCreateToken(p)).toThrow(/readable by other users/);
    }
    rmSync(dir2, { recursive: true, force: true });
  });
});

// ===========================================================================
describe('channel plumbing', () => {
// ===========================================================================

  it('never puts a raw transport identity in the principal ref', () => {
    const ref = opaquePrincipal('wa', '+447700900123');
    expect(ref).not.toContain('447700900123');
    expect(ref).toMatch(/^wa:[A-Za-z0-9_-]{22}$/);
    // Stable, so the same sender maps to the same session.
    expect(opaquePrincipal('wa', '+447700900123')).toBe(ref);
    expect(opaquePrincipal('tg', '+447700900123')).not.toBe(ref);
  });

  it('splits long output on natural boundaries', () => {
    const text = 'para one.\n\npara two is longer and has several words in it.\n\npara three.';
    const chunks = chunkForTransport(text, 30);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.join(' ').replace(/\s+/g, ' ')).toContain('para three');
    for (const c of chunks) expect(c.length).toBeLessThanOrEqual(30);
  });

  it('returns short text unchanged', () => {
    expect(chunkForTransport('short', 100)).toEqual(['short']);
  });

  it('verifies an HMAC signature in constant time and rejects a forgery', () => {
    const secret = 'shhh';
    const payload = '{"hello":"world"}';
    const good = verifyHmac({ payload, signature:
      'sha256=' + require('node:crypto').createHmac('sha256', secret).update(payload).digest('hex'),
      secret, prefix: 'sha256=' });
    expect(good).toBe(true);
    expect(verifyHmac({ payload, signature: 'sha256=' + 'f'.repeat(64), secret, prefix: 'sha256=' })).toBe(false);
    expect(verifyHmac({ payload, signature: 'short', secret, prefix: 'sha256=' })).toBe(false);
  });

  it('slack rejects a replayed request via the timestamp window', async () => {
    const deps = { secret: (r: string) => r.endsWith('signing_secret') ? 'sec' : 'xoxb-test',
                   http: null as never };
    const slack = new SlackAdapter('slack', 'slack', deps);
    await slack.start(async () => {});

    const body = '{"type":"event_callback"}';
    const now = Math.floor(Date.now() / 1000);
    const sign = (ts: number) => 'v0=' + require('node:crypto')
      .createHmac('sha256', 'sec').update(`v0:${ts}:${body}`).digest('hex');

    expect(slack.verifySignature({ body, timestamp: String(now), signature: sign(now) })).toBe(true);
    // Six minutes old: a captured request must not replay forever.
    const old = now - 400;
    expect(slack.verifySignature({ body, timestamp: String(old), signature: sign(old) })).toBe(false);
    // Right timestamp, wrong signature.
    expect(slack.verifySignature({ body, timestamp: String(now), signature: 'v0=' + 'a'.repeat(64) })).toBe(false);
  });

  it('slack ignores its own bot echoes', async () => {
    const slack = new SlackAdapter('slack', 'slack',
      { secret: () => 'x', http: null as never });
    expect(slack.normalize({ type: 'event_callback',
      event: { type: 'message', bot_id: 'B1', user: 'U1', text: 'hi', channel: 'C1', ts: '1.0' } })).toBeNull();
    expect(slack.normalize({ type: 'event_callback',
      event: { type: 'message', subtype: 'message_changed', user: 'U1', text: 'hi', channel: 'C1', ts: '1.0' } })).toBeNull();
    const ok = slack.normalize({ type: 'event_callback',
      event: { type: 'message', user: 'U1', text: 'hi', channel: 'C1', ts: '1700000000.1' } });
    expect(ok?.text).toBe('hi');
    expect(ok?.principalRef).not.toContain('U1');
  });

  it('whatsapp refuses an unsigned webhook', async () => {
    const wa = new WhatsAppAdapter('wa', 'wa', {
      secret: (r) => ({ 'wa.access_token': 'tok', 'wa.phone_number_id': '123',
                        'wa.app_secret': 'sec', 'wa.verify_token': 'vt' })[r],
      http: null as never,
    });
    await wa.start(async () => {});
    const body = Buffer.from('{"entry":[]}');
    const good = 'sha256=' + require('node:crypto').createHmac('sha256', 'sec').update(body).digest('hex');
    expect(wa.verifySignature(body, good)).toBe(true);
    expect(wa.verifySignature(body, 'sha256=' + '0'.repeat(64))).toBe(false);
    expect(wa.verifySubscription('subscribe', 'vt', 'challenge-123')).toBe('challenge-123');
    expect(wa.verifySubscription('subscribe', 'wrong', 'challenge-123')).toBeNull();
  });

  it('whatsapp health fails loudly when it cannot verify inbound webhooks', async () => {
    const wa = new WhatsAppAdapter('wa', 'wa', {
      secret: (r) => ({ 'wa.access_token': 'tok', 'wa.phone_number_id': '123' })[r],
      http: null as never,
    });
    await wa.start(async () => {});
    const h = await wa.health();
    expect(h.ok).toBe(false);
    expect(h.detail).toMatch(/app_secret/);
  });

  it('telegram normalizes an update and hashes the sender id', () => {
    const tg = new TelegramAdapter('tg', 'tg', { secret: () => 'token', http: null as never });
    const m = tg.normalize({
      update_id: 1,
      message: { message_id: 9, date: 1700000000, text: 'hello',
                 from: { id: 4242, first_name: 'Ada' }, chat: { id: -100, type: 'private' } },
    });
    expect(m?.text).toBe('hello');
    expect(m?.isDirect).toBe(true);
    expect(m?.externalId).toBe('-100:9');
    expect(m?.principalRef).not.toContain('4242');
  });

  it('dedupes redelivered messages', () => {
    const d = new MessageDeduper();
    expect(d.isDuplicate('tg', 'm1')).toBe(false);
    expect(d.isDuplicate('tg', 'm1')).toBe(true);
    expect(d.isDuplicate('slack', 'm1')).toBe(false);   // scoped per channel
  });

  it('rate limits per principal without starving others', () => {
    const rl = new RateLimiter(60, 2);
    expect(rl.tryConsume('alice')).toBe(true);
    expect(rl.tryConsume('alice')).toBe(true);
    expect(rl.tryConsume('alice')).toBe(false);
    expect(rl.tryConsume('bob')).toBe(true);
  });
});
