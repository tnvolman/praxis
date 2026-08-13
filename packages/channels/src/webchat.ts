/**
 * Webchat: the built-in channel backing the Control UI.
 *
 * Runs in-process with no external credentials, so it is the channel that always
 * works -- the one you use to recover when Telegram's token has expired and you
 * need to ask the agent what went wrong.
 *
 * Delivery is server-sent events rather than a websocket: SSE reconnects
 * automatically, survives proxies that mangle upgrades, and carries a native
 * `Last-Event-ID` that maps directly onto the outbox's resume-by-seq. A
 * websocket would need all of that rebuilt by hand.
 */

import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import type { ServerResponse } from 'node:http';
import type { ChannelAdapter, InboundMessage, OutboundResult } from './channel.js';
import type { Fragment } from '../../kernel/src/session/outbox.js';

interface Subscriber {
  readonly id: string;
  readonly principalRef: string;
  readonly res: ServerResponse;
  lastSeq: number;
  alive: boolean;
}

export class WebchatAdapter extends EventEmitter implements ChannelAdapter {
  readonly kind = 'webchat' as const;
  private readonly subscribers = new Map<string, Subscriber>();
  private onMessage: ((m: InboundMessage) => Promise<void>) | null = null;
  private keepAlive: NodeJS.Timeout | null = null;

  constructor(readonly id = 'webchat') { super(); }

  get ready(): boolean { return this.onMessage !== null; }

  async start(onMessage: (m: InboundMessage) => Promise<void>): Promise<void> {
    this.onMessage = onMessage;
    // Comment frames stop intermediaries from timing out an idle stream.
    this.keepAlive = setInterval(() => {
      for (const s of this.subscribers.values()) {
        if (!s.alive) continue;
        try { s.res.write(': keepalive\n\n'); } catch { this.drop(s.id); }
      }
    }, 15_000);
    this.keepAlive.unref?.();
  }

  async stop(): Promise<void> {
    if (this.keepAlive) clearInterval(this.keepAlive);
    for (const s of this.subscribers.values()) { try { s.res.end(); } catch { /* closing */ } }
    this.subscribers.clear();
    this.onMessage = null;
  }

  /** Attach an SSE stream. `lastEventId` resumes an interrupted connection. */
  subscribe(res: ServerResponse, principalRef: string, lastEventId: number): string {
    const id = `sub_${randomBytes(6).toString('hex')}`;
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    res.write(`retry: 2000\n\n`);

    const sub: Subscriber = { id, principalRef, res, lastSeq: lastEventId, alive: true };
    this.subscribers.set(id, sub);
    res.on('close', () => this.drop(id));
    this.emit('subscribed', { id, principalRef, lastEventId });
    return id;
  }

  private drop(id: string): void {
    const s = this.subscribers.get(id);
    if (s) { s.alive = false; this.subscribers.delete(id); }
  }

  /** Called by the gateway when the UI posts a message. */
  async ingest(args: {
    principalRef: string; displayName: string; text: string; externalId?: string;
  }): Promise<void> {
    if (!this.onMessage) throw new Error('webchat adapter is not started');
    await this.onMessage({
      channelId: this.id,
      kind: 'webchat',
      principalRef: args.principalRef,
      displayName: args.displayName,
      text: args.text,
      attachments: [],
      externalId: args.externalId ?? `web_${randomBytes(8).toString('hex')}`,
      receivedAt: Date.now(),
      isDirect: true,
    });
  }

  async send(sessionRef: string, fragment: Fragment): Promise<OutboundResult> {
    const targets = [...this.subscribers.values()].filter((s) => s.alive);
    if (targets.length === 0) {
      // Nobody is listening. Retryable: the outbox holds it until the tab
      // reconnects, which is exactly the "closed my laptop mid-answer" case.
      return { ok: false, retryable: true, detail: 'no active webchat subscriber' };
    }

    const payload = JSON.stringify({
      seq: fragment.seq, sessionId: fragment.sessionId, kind: fragment.kind,
      body: fragment.body, endsTurn: fragment.endsTurn, at: fragment.createdAt,
    });
    // The SSE id is the outbox seq, so Last-Event-ID resumption is exact.
    const frame = `id: ${fragment.seq}\nevent: fragment\ndata: ${payload}\n\n`;

    let delivered = 0;
    for (const s of targets) {
      try { s.res.write(frame); s.lastSeq = fragment.seq; delivered++; }
      catch { this.drop(s.id); }
    }
    void sessionRef;
    return delivered > 0
      ? { ok: true, externalId: String(fragment.seq) }
      : { ok: false, retryable: true, detail: 'all subscribers disconnected mid-write' };
  }

  async presence(_sessionRef: string, state: 'typing' | 'idle'): Promise<void> {
    const frame = `event: presence\ndata: ${JSON.stringify({ state })}\n\n`;
    for (const s of this.subscribers.values()) {
      try { s.res.write(frame); } catch { this.drop(s.id); }
    }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    return {
      ok: this.ready,
      detail: this.ready
        ? `${this.subscribers.size} subscriber(s)`
        : 'adapter not started',
    };
  }

  get subscriberCount(): number { return this.subscribers.size; }
}
