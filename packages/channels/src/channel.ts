/**
 * Channel adapters.
 *
 * A channel is a transport: WhatsApp, Telegram, Slack, Discord, iMessage, a
 * browser tab, a terminal.
 *
 * THE INVARIANT THAT MAKES THIS SAFE:
 *
 *   A channel adapter holds NO capability token. It cannot call a tool, read
 *   memory, or spend a budget. It converts bytes on a wire into an InboundMessage
 *   and hands that to the router, and it converts outbound Fragments back into
 *   bytes. That is all it can do.
 *
 * Consequently every adapter -- including one written by a third party for a
 * network you have never heard of -- is inside the same blast radius as a hostile
 * email. All inbound content is `world_untrusted` and goes to the quarantine
 * zone. There is no "trusted channel": a message from the owner's own phone is
 * still text that arrived over a network someone else can inject into.
 *
 * Identity is the ONE thing a channel asserts, and it is treated as a claim
 * rather than a fact: a `principalRef` selects which grant applies, and is only
 * as strong as the transport's authentication. That is why unknown senders get
 * an isolated session by default rather than the owner's grant.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Fragment } from '../../kernel/src/session/outbox.js';
import { LabelSet } from '../../kernel/src/labels.js';

export type ChannelKind = 'webchat' | 'telegram' | 'slack' | 'discord' | 'whatsapp' | 'imessage' | 'cli';

export interface Attachment {
  readonly kind: 'image' | 'audio' | 'video' | 'file';
  readonly mimeType: string;
  readonly bytes: number;
  /** Opaque handle; the raw bytes are fetched through the mediated proxy. */
  readonly ref: string;
  readonly filename?: string;
}

export interface InboundMessage {
  readonly channelId: string;
  readonly kind: ChannelKind;
  /** Channel-scoped, opaque. Never a raw phone number in the clear. */
  readonly principalRef: string;
  readonly displayName: string;
  /** Untrusted. Goes to quarantine, never to the planner. */
  readonly text: string;
  readonly attachments: readonly Attachment[];
  /** Transport message id, for dedupe across retried webhooks. */
  readonly externalId: string;
  readonly receivedAt: number;
  readonly threadRef?: string;
  readonly isDirect: boolean;
  readonly raw?: unknown;
}

export interface OutboundResult {
  readonly ok: boolean;
  readonly retryable?: boolean;
  readonly detail?: string;
  readonly externalId?: string;
}

export interface ChannelAdapter {
  readonly id: string;
  readonly kind: ChannelKind;
  /** True once credentials are present and the transport is reachable. */
  readonly ready: boolean;

  start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void>;
  stop(): Promise<void>;

  /** Deliver one fragment. Must be idempotent w.r.t. `fragment.idempotencyKey`. */
  send(sessionRef: string, fragment: Fragment): Promise<OutboundResult>;

  /** Typing indicator, read receipt, etc. Best-effort; failures are ignored. */
  presence?(sessionRef: string, state: 'typing' | 'idle'): Promise<void>;

  health(): Promise<{ ok: boolean; detail: string }>;
}

/** Inbound content is untrusted by construction; there is no way to mark it otherwise. */
export function labelsForInbound(): LabelSet {
  return LabelSet.of(['public:web'], 'world_untrusted');
}

/**
 * Message deduplication.
 *
 * Every one of these transports retries webhooks, and several deliver the same
 * message twice under normal operation. Without dedupe an agent double-books a
 * meeting because Telegram resent an update.
 */
export class MessageDeduper {
  private readonly seen = new Map<string, number>();
  constructor(private readonly ttlMs = 10 * 60_000, private readonly max = 10_000) {}

  isDuplicate(channelId: string, externalId: string): boolean {
    const key = `${channelId}:${externalId}`;
    const now = Date.now();
    if (this.seen.size > this.max) this.sweep(now);
    const prev = this.seen.get(key);
    if (prev !== undefined && now - prev < this.ttlMs) return true;
    this.seen.set(key, now);
    return false;
  }

  private sweep(now: number): void {
    for (const [k, t] of this.seen) if (now - t > this.ttlMs) this.seen.delete(k);
  }
}

/**
 * Token-bucket rate limiter, per principal.
 *
 * Protects against a chatty or hostile sender consuming the whole budget. Keyed
 * on the principal, not the channel, so one noisy contact cannot starve the rest.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; last: number }>();

  constructor(private readonly perMinute: number, private readonly burst: number) {}

  tryConsume(key: string, now = Date.now()): boolean {
    const b = this.buckets.get(key) ?? { tokens: this.burst, last: now };
    const refill = ((now - b.last) / 60_000) * this.perMinute;
    b.tokens = Math.min(this.burst, b.tokens + refill);
    b.last = now;
    if (b.tokens < 1) { this.buckets.set(key, b); return false; }
    b.tokens -= 1;
    this.buckets.set(key, b);
    return true;
  }

  reset(key: string): void { this.buckets.delete(key); }
}

/** Constant-time HMAC comparison for webhook signature verification. */
export function verifyHmac(args: {
  payload: string | Buffer;
  signature: string;
  secret: string;
  algorithm?: string;
  prefix?: string;
}): boolean {
  const { payload, signature, secret, algorithm = 'sha256', prefix = '' } = args;
  const expected = prefix + createHmac(algorithm, secret).update(payload).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(signature.trim());
  if (a.length !== b.length) { timingSafeEqual(a, a); return false; }
  return timingSafeEqual(a, b);
}

/**
 * Split a long reply into transport-sized chunks on natural boundaries.
 *
 * Splitting mid-word or mid-code-fence produces garbled output and, for code,
 * output that renders as broken markup. Prefers paragraph, then line, then
 * sentence, then a hard cut.
 */
export function chunkForTransport(text: string, limit: number): string[] {
  if (text.length <= limit) return [text];
  const out: string[] = [];
  let rest = text;

  while (rest.length > limit) {
    let cut = -1;
    for (const sep of ['\n\n', '\n', '. ', ' ']) {
      const idx = rest.lastIndexOf(sep, limit);
      // Only accept a boundary that is not pathologically early.
      if (idx > limit * 0.5) { cut = idx + (sep === '\n\n' ? 2 : sep.length); break; }
    }
    if (cut <= 0) cut = limit;
    out.push(rest.slice(0, cut).trimEnd());
    rest = rest.slice(cut).trimStart();
  }
  if (rest) out.push(rest);
  return out;
}

/** Registry of live adapters. */
export class ChannelRegistry {
  private readonly adapters = new Map<string, ChannelAdapter>();

  register(a: ChannelAdapter): this { this.adapters.set(a.id, a); return this; }
  get(id: string): ChannelAdapter | undefined { return this.adapters.get(id); }
  list(): ChannelAdapter[] { return [...this.adapters.values()]; }

  async startAll(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    await Promise.all(this.list().map(async (a) => {
      try { await a.start(onMessage); }
      catch (e) {
        // One broken adapter must not prevent the rest of the system starting.
        process.stderr.write(`channel ${a.id} failed to start: ${String(e)}\n`);
      }
    }));
  }

  async stopAll(): Promise<void> {
    await Promise.all(this.list().map((a) => a.stop().catch(() => {})));
  }

  async healthAll(): Promise<Array<{ id: string; kind: ChannelKind; ok: boolean; detail: string }>> {
    return Promise.all(this.list().map(async (a) => {
      try { const h = await a.health(); return { id: a.id, kind: a.kind, ...h }; }
      catch (e) { return { id: a.id, kind: a.kind, ok: false, detail: String(e) }; }
    }));
  }
}
