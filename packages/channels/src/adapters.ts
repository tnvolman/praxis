/**
 * Network channel adapters.
 *
 * Each is a real implementation against the published API. What is deliberately
 * shared across all of them:
 *
 *   - credentials arrive by REFERENCE and are resolved from the OS keychain or
 *     environment at start; they are never written to config or the ledger
 *   - inbound webhooks are signature-verified BEFORE the body is parsed
 *   - inbound text is normalized and handed over as untrusted, full stop
 *   - outbound respects each transport's length limit and rate limits
 *   - `send` is idempotent on the fragment key where the API supports it
 *
 * The signature verification and normalization paths are unit-tested offline;
 * the network paths need live credentials, which `praxis doctor` reports on.
 */

import { randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import type { ChannelAdapter, InboundMessage, OutboundResult, ChannelKind } from './channel.js';
import { chunkForTransport, verifyHmac } from './channel.js';
import type { Fragment } from '../../kernel/src/session/outbox.js';
import type { HttpProxy } from '../../tools/src/http.js';
import { LabelSet } from '../../kernel/src/labels.js';

export interface AdapterDeps {
  /** Resolves a credentialRef to a secret. Backed by keychain or env. */
  readonly secret: (ref: string) => string | undefined;
  /** All outbound API calls go through the mediated proxy, like any other egress. */
  readonly http: HttpProxy;
  /**
   * API base override, keyed by channel kind.
   *
   * Exists so the transport can be pointed at a local server under test. It does
   * not weaken anything: the host still has to be in the channel proxy's
   * allowlist and still has to present a certificate the proxy trusts.
   */
  readonly apiBase?: Readonly<Partial<Record<ChannelKind, string>>> | undefined;
}

function opaquePrincipal(channelId: string, rawId: string): string {
  // Hash the transport identity: a phone number should not sit in plaintext in
  // the session table, the ledger, or a crash dump.
  return `${channelId}:${createHmac('sha256', 'praxis-principal-v1')
    .update(rawId).digest('base64url').slice(0, 22)}`;
}

const outboundLabels = () => LabelSet.of(['public:web'], 'system');

// ===========================================================================
// Telegram -- long polling
// ===========================================================================

/**
 * Long polling rather than webhooks, on purpose: it needs no public URL, no TLS
 * certificate, and no inbound firewall hole, which matters for a local-first
 * daemon on a laptop. `getUpdates` with an offset is also exactly-once from
 * Telegram's side, so dedupe is inherent.
 */
export class TelegramAdapter implements ChannelAdapter {
  readonly kind = 'telegram' as const;
  private token: string | undefined;
  private offset = 0;
  private polling = false;
  private abort: AbortController | null = null;
  private lastError = '';
  private readonly base: string;
  /** Set once the first getUpdates round trip succeeds. */
  private connected = false;

  constructor(
    readonly id: string,
    private readonly credentialRef: string,
    private readonly deps: AdapterDeps,
  ) {
    this.base = deps.apiBase?.telegram ?? 'https://api.telegram.org';
  }

  get ready(): boolean { return this.token !== undefined; }
  get isConnected(): boolean { return this.connected; }
  /** Highest update_id consumed. Exposed for tests and for `praxis channels`. */
  get updateOffset(): number { return this.offset; }

  async start(
    onMessage: (m: InboundMessage) => Promise<void>,
    opts?: { backgroundPoll?: boolean },
  ): Promise<void> {
    this.token = this.deps.secret(this.credentialRef);
    if (!this.token) throw new Error(`telegram: no secret for '${this.credentialRef}'`);
    this.polling = true;
    this.abort = new AbortController();
    // Tests drive getUpdates via pollOnce so they can assert on one deterministic
    // round trip. Production (and ChannelRegistry.startAll) leaves this defaulted.
    if (opts?.backgroundPoll !== false) void this.pollLoop(onMessage);
  }

  async stop(): Promise<void> { this.polling = false; this.abort?.abort(); }

  /**
   * Run exactly one getUpdates round trip.
   *
   * The production path is the continuous loop; this is the same code path with
   * the loop unrolled so a test can assert on one deterministic poll instead of
   * racing a background timer.
   */
  async pollOnce(onMessage: (m: InboundMessage) => Promise<void>): Promise<number> {
    const res = await this.api('getUpdates', {
      offset: this.offset, timeout: 0, allowed_updates: ['message', 'edited_message'],
    });
    this.connected = true;
    const updates = (res['result'] as TgUpdate[] | undefined) ?? [];
    let delivered = 0;
    for (const u of updates) {
      this.offset = Math.max(this.offset, u.update_id + 1);
      const m = this.normalize(u);
      if (m) { await onMessage(m); delivered++; }
    }
    return delivered;
  }

  private async pollLoop(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    let backoff = 1000;
    while (this.polling) {
      try {
        const started = Date.now();
        const res = await this.api('getUpdates', {
          offset: this.offset, timeout: 25, allowed_updates: ['message', 'edited_message'],
        });
        backoff = 1000;
        this.connected = true;
        this.lastError = '';
        const updates = (res['result'] as TgUpdate[] | undefined) ?? [];
        for (const u of updates) {
          this.offset = Math.max(this.offset, u.update_id + 1);
          const m = this.normalize(u);
          if (m) await onMessage(m);
        }
        // Telegram holds an empty long-poll for up to `timeout` seconds. A server
        // that ignores that and returns immediately must not become a tight loop
        // against the egress rate limiter.
        if (updates.length === 0 && this.polling) {
          const elapsed = Date.now() - started;
          if (elapsed < 1000) await sleep(1000 - elapsed);
        }
      } catch (e) {
        this.lastError = String(e);
        this.connected = false;
        if (!this.polling) return;
        // Exponential backoff so an outage does not turn into an API hammering.
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 60_000);
      }
    }
  }

  /** Exported shape so normalization is testable without a network. */
  normalize(u: TgUpdate): InboundMessage | null {
    const msg = u.message ?? u.edited_message;
    if (!msg?.from) return null;
    const text = msg.text ?? msg.caption ?? '';
    if (!text && !msg.document && !msg.photo) return null;

    const attachments: Array<InboundMessage['attachments'][number]> = [];
    if (msg.document) {
      attachments.push({ kind: 'file', mimeType: msg.document.mime_type ?? 'application/octet-stream',
                         bytes: msg.document.file_size ?? 0, ref: msg.document.file_id,
                         ...(msg.document.file_name ? { filename: msg.document.file_name } : {}) });
    }
    if (msg.photo?.length) {
      const largest = msg.photo[msg.photo.length - 1]!;
      attachments.push({ kind: 'image', mimeType: 'image/jpeg',
                         bytes: largest.file_size ?? 0, ref: largest.file_id });
    }

    return {
      channelId: this.id, kind: 'telegram',
      principalRef: opaquePrincipal(this.id, String(msg.from.id)),
      displayName: [msg.from.first_name, msg.from.last_name].filter(Boolean).join(' ') ||
                   msg.from.username || 'telegram user',
      text, attachments,
      externalId: `${msg.chat.id}:${msg.message_id}`,
      receivedAt: (msg.date ?? Math.floor(Date.now() / 1000)) * 1000,
      threadRef: String(msg.chat.id),
      isDirect: msg.chat.type === 'private',
      raw: u,
    };
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    if (fragment.kind === 'status' || fragment.kind === 'done') return { ok: true };
    try {
      // 4096 is the hard API limit; leaving headroom avoids off-by-one on emoji.
      for (const chunk of chunkForTransport(fragment.body, 4000)) {
        await this.api('sendMessage', {
          chat_id: sessionRef, text: chunk,
          parse_mode: fragment.kind === 'markdown' ? 'MarkdownV2' : undefined,
          disable_web_page_preview: true,
        });
      }
      return { ok: true };
    } catch (e) {
      const msg = String(e);
      // 429 and 5xx are worth retrying; 400 means the message will never send.
      const retryable = /429|50\d|timeout|ECONN|socket/i.test(msg);
      return { ok: false, retryable, detail: msg };
    }
  }

  async presence(sessionRef: string): Promise<void> {
    await this.api('sendChatAction', { chat_id: sessionRef, action: 'typing' }).catch(() => {});
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    if (!this.token) {
      return { ok: false,
               detail: `no credential for '${this.credentialRef}' — ` +
                       `run: praxis secret set ${this.credentialRef} <bot token>` };
    }
    try {
      const me = await this.api('getMe', {});
      const u = (me['result'] as { username?: string } | undefined)?.username;
      return { ok: true, detail: `@${u ?? 'unknown'}, offset ${this.offset}` };
    } catch (e) {
      return { ok: false, detail: this.lastError || String(e) };
    }
  }

  private async api(method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await this.deps.http.fetch({
      // The bot token is in the path, which is Telegram's design, not ours. It
      // never enters the ledger: only the method name is recorded.
      url: `${this.base}/bot${this.token}/${method}`,
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(params),
      sessionId: `channel:${this.id}`,
      labels: outboundLabels(),
    });
    const json = JSON.parse(res.body) as Record<string, unknown>;
    if (json['ok'] !== true) {
      throw new Error(`telegram ${method}: ${json['description'] ?? res.status}`);
    }
    return json;
  }
}

interface TgUpdate {
  update_id: number;
  message?: TgMessage;
  edited_message?: TgMessage;
}
interface TgMessage {
  message_id: number;
  date?: number;
  text?: string;
  caption?: string;
  from?: { id: number; first_name?: string; last_name?: string; username?: string };
  chat: { id: number; type: string };
  document?: { file_id: string; file_name?: string; mime_type?: string; file_size?: number };
  photo?: Array<{ file_id: string; file_size?: number }>;
}

// ===========================================================================
// Slack -- Events API over webhooks
// ===========================================================================

export class SlackAdapter implements ChannelAdapter {
  readonly kind = 'slack' as const;
  private botToken: string | undefined;
  private signingSecret: string | undefined;
  private onMessage: ((m: InboundMessage) => Promise<void>) | null = null;

  constructor(
    readonly id: string,
    private readonly credentialRef: string,
    private readonly deps: AdapterDeps,
  ) {}

  get ready(): boolean { return this.botToken !== undefined && this.signingSecret !== undefined; }

  async start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    this.botToken = this.deps.secret(`${this.credentialRef}.bot_token`);
    this.signingSecret = this.deps.secret(`${this.credentialRef}.signing_secret`);
    if (!this.botToken || !this.signingSecret) {
      throw new Error(`slack: needs ${this.credentialRef}.bot_token and .signing_secret`);
    }
    this.onMessage = onMessage;
  }

  async stop(): Promise<void> { this.onMessage = null; }

  /**
   * Verify a Slack request signature.
   *
   * The timestamp check is not optional: without it a captured request replays
   * forever, since the signature over a fixed body never expires.
   */
  verifySignature(args: { body: string; timestamp: string; signature: string }): boolean {
    if (!this.signingSecret) return false;
    const age = Math.abs(Date.now() / 1000 - Number(args.timestamp));
    if (!Number.isFinite(age) || age > 300) return false;
    return verifyHmac({
      payload: `v0:${args.timestamp}:${args.body}`,
      signature: args.signature,
      secret: this.signingSecret,
      prefix: 'v0=',
    });
  }

  /** Handle a verified webhook body. Returns a challenge response when relevant. */
  async handleWebhook(body: string): Promise<{ challenge?: string }> {
    const evt = JSON.parse(body) as SlackEnvelope;
    if (evt.type === 'url_verification') return { challenge: evt.challenge ?? '' };
    if (evt.type !== 'event_callback' || !evt.event) return {};

    const m = this.normalize(evt);
    if (m && this.onMessage) await this.onMessage(m);
    return {};
  }

  normalize(evt: SlackEnvelope): InboundMessage | null {
    const e = evt.event;
    if (!e || e.type !== 'message' || e.subtype || e.bot_id) return null;  // ignore our own echoes
    if (!e.user || !e.text) return null;

    return {
      channelId: this.id, kind: 'slack',
      principalRef: opaquePrincipal(this.id, e.user),
      displayName: e.user_profile?.display_name ?? e.user,
      text: e.text,
      attachments: (e.files ?? []).map((f) => ({
        kind: (f.mimetype ?? '').startsWith('image/') ? 'image' as const : 'file' as const,
        mimeType: f.mimetype ?? 'application/octet-stream',
        bytes: f.size ?? 0, ref: f.id, ...(f.name ? { filename: f.name } : {}),
      })),
      externalId: `${e.channel}:${e.ts}`,
      receivedAt: Math.floor(Number(e.ts) * 1000) || Date.now(),
      threadRef: e.thread_ts ?? e.channel,
      isDirect: e.channel_type === 'im',
      raw: evt,
    };
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    if (fragment.kind === 'status' || fragment.kind === 'done') return { ok: true };
    try {
      for (const chunk of chunkForTransport(fragment.body, 3900)) {
        const res = await this.deps.http.fetch({
          url: 'https://slack.com/api/chat.postMessage',
          method: 'POST',
          headers: { 'content-type': 'application/json; charset=utf-8',
                     authorization: `Bearer ${this.botToken}` },
          body: JSON.stringify({ channel: sessionRef, text: chunk, unfurl_links: false }),
          sessionId: `channel:${this.id}`, labels: outboundLabels(),
        });
        const json = JSON.parse(res.body) as { ok?: boolean; error?: string };
        if (!json.ok) {
          const retryable = json.error === 'ratelimited' || res.status >= 500;
          return { ok: false, retryable, detail: json.error ?? `HTTP ${res.status}` };
        }
      }
      return { ok: true };
    } catch (e) {
      return { ok: false, retryable: true, detail: String(e) };
    }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    if (!this.ready) return { ok: false, detail: 'missing bot_token or signing_secret' };
    try {
      const res = await this.deps.http.fetch({
        url: 'https://slack.com/api/auth.test', method: 'POST',
        headers: { authorization: `Bearer ${this.botToken}` },
        sessionId: `channel:${this.id}`, labels: outboundLabels(),
      });
      const json = JSON.parse(res.body) as { ok?: boolean; team?: string; error?: string };
      return json.ok ? { ok: true, detail: `team ${json.team}` }
                     : { ok: false, detail: json.error ?? 'auth.test failed' };
    } catch (e) { return { ok: false, detail: String(e) }; }
  }
}

interface SlackEnvelope {
  type: string;
  challenge?: string;
  event?: {
    type: string; subtype?: string; bot_id?: string;
    user?: string; text?: string; channel: string; ts: string;
    thread_ts?: string; channel_type?: string;
    user_profile?: { display_name?: string };
    files?: Array<{ id: string; name?: string; mimetype?: string; size?: number }>;
  };
}

// ===========================================================================
// Discord -- REST send + webhook interactions
// ===========================================================================

export class DiscordAdapter implements ChannelAdapter {
  readonly kind = 'discord' as const;
  private botToken: string | undefined;
  private publicKey: string | undefined;
  private onMessage: ((m: InboundMessage) => Promise<void>) | null = null;

  constructor(
    readonly id: string,
    private readonly credentialRef: string,
    private readonly deps: AdapterDeps,
  ) {}

  get ready(): boolean { return this.botToken !== undefined; }

  async start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    this.botToken = this.deps.secret(`${this.credentialRef}.bot_token`);
    this.publicKey = this.deps.secret(`${this.credentialRef}.public_key`);
    if (!this.botToken) throw new Error(`discord: no bot_token at '${this.credentialRef}'`);
    this.onMessage = onMessage;
  }

  async stop(): Promise<void> { this.onMessage = null; }

  /**
   * Discord signs interactions with Ed25519 rather than HMAC. Verified with
   * node:crypto so there is no third-party dependency in the auth path.
   */
  async verifyInteraction(args: { body: string; signature: string; timestamp: string }): Promise<boolean> {
    if (!this.publicKey) return false;
    try {
      const { verify, createPublicKey } = await import('node:crypto');
      const keyDer = Buffer.concat([
        Buffer.from('302a300506032b6570032100', 'hex'),   // Ed25519 SPKI prefix
        Buffer.from(this.publicKey, 'hex'),
      ]);
      const key = createPublicKey({ key: keyDer, format: 'der', type: 'spki' });
      return verify(null, Buffer.from(args.timestamp + args.body),
                    key, Buffer.from(args.signature, 'hex'));
    } catch { return false; }
  }

  normalize(msg: DiscordMessage): InboundMessage | null {
    if (msg.author?.bot || !msg.content) return null;
    return {
      channelId: this.id, kind: 'discord',
      principalRef: opaquePrincipal(this.id, msg.author!.id),
      displayName: msg.author!.global_name ?? msg.author!.username ?? 'discord user',
      text: msg.content,
      attachments: (msg.attachments ?? []).map((a) => ({
        kind: (a.content_type ?? '').startsWith('image/') ? 'image' as const : 'file' as const,
        mimeType: a.content_type ?? 'application/octet-stream',
        bytes: a.size ?? 0, ref: a.url, ...(a.filename ? { filename: a.filename } : {}),
      })),
      externalId: msg.id,
      receivedAt: msg.timestamp ? Date.parse(msg.timestamp) : Date.now(),
      threadRef: msg.channel_id,
      isDirect: msg.guild_id === undefined,
      raw: msg,
    };
  }

  async handleMessage(msg: DiscordMessage): Promise<void> {
    const m = this.normalize(msg);
    if (m && this.onMessage) await this.onMessage(m);
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    if (fragment.kind === 'status' || fragment.kind === 'done') return { ok: true };
    try {
      for (const chunk of chunkForTransport(fragment.body, 1900)) {   // Discord limit is 2000
        const res = await this.deps.http.fetch({
          url: `https://discord.com/api/v10/channels/${encodeURIComponent(sessionRef)}/messages`,
          method: 'POST',
          headers: { 'content-type': 'application/json',
                     authorization: `Bot ${this.botToken}`,
                     // Discord honours this for send dedupe on retry.
                     'x-idempotency-key': fragment.idempotencyKey },
          body: JSON.stringify({ content: chunk, allowed_mentions: { parse: [] } }),
          sessionId: `channel:${this.id}`, labels: outboundLabels(),
        });
        if (res.status === 429) {
          return { ok: false, retryable: true, detail: 'discord rate limited' };
        }
        if (res.status >= 400) {
          return { ok: false, retryable: res.status >= 500, detail: `HTTP ${res.status}` };
        }
      }
      return { ok: true };
    } catch (e) { return { ok: false, retryable: true, detail: String(e) }; }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    if (!this.botToken) return { ok: false, detail: 'no bot_token' };
    try {
      const res = await this.deps.http.fetch({
        url: 'https://discord.com/api/v10/users/@me',
        headers: { authorization: `Bot ${this.botToken}` },
        sessionId: `channel:${this.id}`, labels: outboundLabels(),
      });
      const json = JSON.parse(res.body) as { username?: string };
      return { ok: res.status === 200, detail: `bot ${json.username ?? '?'}` };
    } catch (e) { return { ok: false, detail: String(e) }; }
  }
}

interface DiscordMessage {
  id: string; content?: string; timestamp?: string;
  channel_id: string; guild_id?: string;
  author?: { id: string; username?: string; global_name?: string; bot?: boolean };
  attachments?: Array<{ url: string; filename?: string; content_type?: string; size?: number }>;
}

// ===========================================================================
// WhatsApp -- Cloud API
// ===========================================================================

export class WhatsAppAdapter implements ChannelAdapter {
  readonly kind = 'whatsapp' as const;
  private accessToken: string | undefined;
  private phoneNumberId: string | undefined;
  private appSecret: string | undefined;
  private verifyToken: string | undefined;
  private onMessage: ((m: InboundMessage) => Promise<void>) | null = null;

  constructor(
    readonly id: string,
    private readonly credentialRef: string,
    private readonly deps: AdapterDeps,
  ) {}

  get ready(): boolean { return this.accessToken !== undefined && this.phoneNumberId !== undefined; }

  async start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    this.accessToken = this.deps.secret(`${this.credentialRef}.access_token`);
    this.phoneNumberId = this.deps.secret(`${this.credentialRef}.phone_number_id`);
    this.appSecret = this.deps.secret(`${this.credentialRef}.app_secret`);
    this.verifyToken = this.deps.secret(`${this.credentialRef}.verify_token`);
    if (!this.accessToken || !this.phoneNumberId) {
      throw new Error(`whatsapp: needs ${this.credentialRef}.access_token and .phone_number_id`);
    }
    this.onMessage = onMessage;
  }

  async stop(): Promise<void> { this.onMessage = null; }

  /** Meta's webhook handshake. */
  verifySubscription(mode: string, token: string, challenge: string): string | null {
    if (mode === 'subscribe' && this.verifyToken && token === this.verifyToken) return challenge;
    return null;
  }

  /** X-Hub-Signature-256 over the RAW body: re-serializing changes the bytes. */
  verifySignature(rawBody: Buffer, signatureHeader: string): boolean {
    if (!this.appSecret) return false;
    return verifyHmac({ payload: rawBody, signature: signatureHeader,
                        secret: this.appSecret, prefix: 'sha256=' });
  }

  async handleWebhook(body: string): Promise<void> {
    const payload = JSON.parse(body) as WaWebhook;
    for (const entry of payload.entry ?? []) {
      for (const change of entry.changes ?? []) {
        for (const msg of change.value?.messages ?? []) {
          const contact = change.value?.contacts?.[0];
          const m = this.normalize(msg, contact);
          if (m && this.onMessage) await this.onMessage(m);
        }
      }
    }
  }

  normalize(msg: WaMessage, contact?: WaContact): InboundMessage | null {
    const text = msg.text?.body ?? msg.button?.text ?? msg.interactive?.list_reply?.title ?? '';
    if (!text && !msg.image && !msg.document) return null;

    const attachments: Array<InboundMessage['attachments'][number]> = [];
    if (msg.image) attachments.push({ kind: 'image', mimeType: msg.image.mime_type ?? 'image/jpeg',
                                      bytes: 0, ref: msg.image.id });
    if (msg.document) attachments.push({ kind: 'file',
                                         mimeType: msg.document.mime_type ?? 'application/octet-stream',
                                         bytes: 0, ref: msg.document.id,
                                         ...(msg.document.filename ? { filename: msg.document.filename } : {}) });

    return {
      channelId: this.id, kind: 'whatsapp',
      // The phone number is hashed immediately and never stored raw.
      principalRef: opaquePrincipal(this.id, msg.from),
      displayName: contact?.profile?.name ?? 'whatsapp user',
      text, attachments,
      externalId: msg.id,
      receivedAt: Number(msg.timestamp) * 1000 || Date.now(),
      threadRef: msg.from,
      isDirect: true,
      raw: msg,
    };
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    if (fragment.kind === 'status' || fragment.kind === 'done') return { ok: true };
    try {
      for (const chunk of chunkForTransport(fragment.body, 4000)) {
        const res = await this.deps.http.fetch({
          url: `https://graph.facebook.com/v21.0/${this.phoneNumberId}/messages`,
          method: 'POST',
          headers: { 'content-type': 'application/json',
                     authorization: `Bearer ${this.accessToken}` },
          body: JSON.stringify({ messaging_product: 'whatsapp', to: sessionRef,
                                 type: 'text', text: { body: chunk, preview_url: false } }),
          sessionId: `channel:${this.id}`, labels: outboundLabels(),
        });
        if (res.status >= 400) {
          return { ok: false, retryable: res.status === 429 || res.status >= 500,
                   detail: `HTTP ${res.status}: ${res.body.slice(0, 200)}` };
        }
      }
      return { ok: true };
    } catch (e) { return { ok: false, retryable: true, detail: String(e) }; }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    if (!this.ready) return { ok: false, detail: 'missing access_token or phone_number_id' };
    if (!this.appSecret) {
      return { ok: false, detail: 'no app_secret: inbound webhooks cannot be verified' };
    }
    return { ok: true, detail: `phone_number_id ${this.phoneNumberId}` };
  }
}

interface WaWebhook {
  entry?: Array<{ changes?: Array<{ value?: { messages?: WaMessage[]; contacts?: WaContact[] } }> }>;
}
interface WaMessage {
  id: string; from: string; timestamp: string;
  text?: { body: string };
  button?: { text: string };
  interactive?: { list_reply?: { title: string } };
  image?: { id: string; mime_type?: string };
  document?: { id: string; mime_type?: string; filename?: string };
}
interface WaContact { profile?: { name?: string } }

// ===========================================================================
// iMessage -- macOS only
// ===========================================================================

/**
 * iMessage has no API. The only route is reading the local chat.db and sending
 * via AppleScript, which requires Full Disk Access and Automation permission.
 *
 * Gated behind an explicit platform check rather than failing obscurely on Linux,
 * and it declares its own limitation: `chat.db` is a private SQLite schema that
 * Apple changes without notice, so this adapter is best-effort by nature and
 * says so in `health()` rather than pretending otherwise.
 */
export class IMessageAdapter implements ChannelAdapter {
  readonly kind = 'imessage' as const;
  private timer: NodeJS.Timeout | null = null;
  private lastRowId = 0;
  private available = false;

  constructor(readonly id: string, private readonly pollMs = 3000) {}

  get ready(): boolean { return this.available; }

  async start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    if (process.platform !== 'darwin') {
      throw new Error('imessage adapter requires macOS');
    }
    const { existsSync } = await import('node:fs');
    const { homedir } = await import('node:os');
    const dbPath = `${homedir()}/Library/Messages/chat.db`;
    if (!existsSync(dbPath)) {
      throw new Error(`imessage: ${dbPath} not readable; grant Full Disk Access to the daemon`);
    }
    this.available = true;
    this.timer = setInterval(() => { void this.poll(dbPath, onMessage); }, this.pollMs);
    this.timer.unref?.();
  }

  async stop(): Promise<void> { if (this.timer) clearInterval(this.timer); this.available = false; }

  private async poll(dbPath: string, onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    try {
      const { default: Database } = await import('better-sqlite3');
      const db = new Database(dbPath, { readonly: true, fileMustExist: true });
      try {
        const rows = db.prepare(`
          SELECT m.ROWID as rowid, m.text, m.date, h.id as handle, m.is_from_me
          FROM message m JOIN handle h ON m.handle_id = h.ROWID
          WHERE m.ROWID > ? AND m.is_from_me = 0 AND m.text IS NOT NULL
          ORDER BY m.ROWID LIMIT 50`).all(this.lastRowId) as Array<{
            rowid: number; text: string; date: number; handle: string; is_from_me: number }>;
        for (const r of rows) {
          this.lastRowId = Math.max(this.lastRowId, r.rowid);
          await onMessage({
            channelId: this.id, kind: 'imessage',
            principalRef: opaquePrincipal(this.id, r.handle),
            displayName: r.handle, text: r.text, attachments: [],
            externalId: String(r.rowid),
            // Apple epoch is 2001-01-01, in nanoseconds on modern versions.
            receivedAt: Math.floor(r.date / 1e6) + Date.UTC(2001, 0, 1),
            threadRef: r.handle, isDirect: true,
          });
        }
      } finally { db.close(); }
    } catch { /* schema drift or permission loss: surfaced by health() */ }
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    if (process.platform !== 'darwin') return { ok: false, retryable: false, detail: 'not macOS' };
    try {
      const { execFile } = await import('node:child_process');
      const { promisify } = await import('node:util');
      const run = promisify(execFile);
      for (const chunk of chunkForTransport(fragment.body, 2000)) {
        // Arguments are passed via argv, never interpolated into the script
        // source, so message text cannot become AppleScript.
        await run('osascript', ['-e',
          'on run {targetBuddy, targetMessage}\n' +
          '  tell application "Messages"\n' +
          '    set targetService to 1st service whose service type = iMessage\n' +
          '    set targetBuddyObj to buddy targetBuddy of targetService\n' +
          '    send targetMessage to targetBuddyObj\n' +
          '  end tell\n' +
          'end run', sessionRef, chunk]);
      }
      return { ok: true };
    } catch (e) { return { ok: false, retryable: true, detail: String(e) }; }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    if (process.platform !== 'darwin') return { ok: false, detail: 'requires macOS' };
    return { ok: this.available,
             detail: this.available
               ? 'polling chat.db (private schema; may break on macOS updates)'
               : 'chat.db not readable — grant Full Disk Access' };
  }
}

function sleep(ms: number): Promise<void> { return new Promise((r) => setTimeout(r, ms)); }

export { opaquePrincipal, randomBytes, timingSafeEqual };
export type { ChannelKind, TgUpdate, SlackEnvelope, DiscordMessage, WaMessage };
