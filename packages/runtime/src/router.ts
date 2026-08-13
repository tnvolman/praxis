/**
 * Router: channel message -> session -> kernel -> outbox -> channel.
 *
 * Lives in `runtime` rather than `kernel` on purpose. The kernel is the core and
 * depends on nothing; adapters depend on the kernel. A router inside the kernel
 * that imported channel types would invert that, and the first person to add a
 * channel would find themselves editing the security core to do it.
 *
 * This is where the security model meets the product. Every inbound message
 * takes exactly this path, and the ordering is the point:
 *
 *   1. dedupe            transports redeliver; a double-booked meeting is a bug
 *   2. rate limit        per principal, so one sender cannot drain the budget
 *   3. identify          known principal -> main session; unknown -> policy
 *   4. QUARANTINE        the text goes to the zero-capability extractor. It is
 *                        never concatenated into a planner prompt, logged as
 *                        content, or used to choose a tool.
 *   5. execute           playbook or agent, under the session's grant
 *   6. outbox            durable, ordered, resumable delivery back out
 *
 * Step 4 is why adding six chat networks does not multiply the attack surface:
 * they all funnel into the same quarantine boundary that already handles hostile
 * email. A new adapter adds a transport, not a trust relationship.
 */

import type { InboundMessage, ChannelRegistry } from '../../channels/src/channel.js';
import { MessageDeduper, RateLimiter, labelsForInbound } from '../../channels/src/channel.js';
import type { SessionManager, Session, Budget } from '../../kernel/src/session/session.js';
import type { Outbox } from '../../kernel/src/session/outbox.js';
import type { Ledger } from '../../kernel/src/ledger/ledger.js';
import type { Capability } from '../../kernel/src/warden/capability.js';
import { LabelSet } from '../../kernel/src/labels.js';
import { PraxisError } from '../../kernel/src/errors.js';

export interface ChannelBinding {
  readonly channelId: string;
  readonly allowedPrincipals: readonly string[];
  readonly unknownSenderPolicy: 'ignore' | 'isolated' | 'reject_with_notice';
  readonly baseline: string;
  readonly budget: Budget;
  readonly rateLimit: { messagesPerMinute: number; burst: number };
}

export type TurnHandler = (args: {
  session: Session;
  message: InboundMessage;
  emit: (kind: 'text' | 'markdown' | 'status' | 'error' | 'tool_call', body: string,
         endsTurn?: boolean) => void;
}) => Promise<void>;

export class RouterError extends PraxisError {
  override readonly name = 'RouterError';
}

export class Router {
  private readonly deduper = new MessageDeduper();
  private readonly limiters = new Map<string, RateLimiter>();
  private readonly bindings = new Map<string, ChannelBinding>();
  private readonly sessionToChannel = new Map<string, { channelId: string; threadRef: string }>();

  constructor(
    private readonly sessions: SessionManager,
    private readonly outbox: Outbox,
    private readonly ledger: Ledger,
    private readonly channels: ChannelRegistry,
    private readonly baselineGrant: (name: string) => Capability,
    private readonly handleTurn: TurnHandler,
  ) {}

  bind(b: ChannelBinding): void {
    this.bindings.set(b.channelId, b);
    this.limiters.set(b.channelId,
      new RateLimiter(b.rateLimit.messagesPerMinute, b.rateLimit.burst));

    // The outbox delivers through the adapter, which holds no capability.
    const adapter = this.channels.get(b.channelId);
    if (adapter) {
      this.outbox.register(b.channelId, async (fragment) => {
        const route = this.sessionToChannel.get(fragment.sessionId);
        return adapter.send(route?.threadRef ?? fragment.sessionId, fragment);
      });
    }
  }

  /** The single entry point for every inbound message on every channel. */
  async onMessage(m: InboundMessage): Promise<void> {
    const binding = this.bindings.get(m.channelId);
    if (!binding) throw new RouterError(`no binding for channel '${m.channelId}'`);

    // 1. Dedupe.
    if (this.deduper.isDuplicate(m.channelId, m.externalId)) {
      this.ledger.append({
        actor: `channel:${m.channelId}`, kind: 'denial', labels: labelsForInbound(),
        payload: { op: 'inbound.duplicate', externalId: m.externalId },
      });
      return;
    }

    // 2. Rate limit, per principal.
    const limiter = this.limiters.get(m.channelId)!;
    if (!limiter.tryConsume(m.principalRef)) {
      this.ledger.append({
        actor: `channel:${m.channelId}`, kind: 'denial', labels: labelsForInbound(),
        payload: { op: 'inbound.rate_limited', principal: m.principalRef,
                   perMinute: binding.rateLimit.messagesPerMinute },
      });
      return;
    }

    // The ledger records that a message ARRIVED and its shape. Never its text:
    // the content belongs behind the quarantine boundary, including in the log.
    this.ledger.append({
      actor: `channel:${m.channelId}`, kind: 'intent', labels: labelsForInbound(),
      payload: { op: 'inbound.received', channel: m.channelId, principal: m.principalRef,
                 bytes: m.text.length, attachments: m.attachments.length,
                 direct: m.isDirect, externalId: m.externalId },
    });

    // 3. Identify.
    const known = binding.allowedPrincipals.length === 0
      ? false
      : binding.allowedPrincipals.includes(m.principalRef);

    let session: Session;
    if (known) {
      session = this.sessions.openMain({
        channelId: m.channelId,
        principalRef: m.principalRef,
        title: `${m.kind}: ${m.displayName}`,
        grant: this.baselineGrant(binding.baseline),
        budget: binding.budget,
      });
    } else {
      switch (binding.unknownSenderPolicy) {
        case 'ignore':
          this.ledger.append({
            actor: 'router', kind: 'denial', labels: labelsForInbound(),
            payload: { op: 'inbound.unknown_sender', channel: m.channelId,
                       principal: m.principalRef, policy: 'ignore' },
          });
          return;

        case 'reject_with_notice':
          // The reply is a constant. Nothing derived from the message is echoed,
          // so this cannot be used to bounce attacker text somewhere useful.
          session = this.sessions.openIsolated({
            title: 'unknown sender notice', reason: 'channel_unknown_sender',
            baseline: binding.baseline, grant: this.baselineGrant(binding.baseline),
            budget: { usd: 0, toolCalls: 0, wallMs: 5_000 },
            channelId: m.channelId, principalRef: m.principalRef,
          });
          this.route(session.id, m);
          this.outbox.append({
            sessionId: session.id, channelId: m.channelId, kind: 'text',
            body: 'This assistant is not configured to talk to you.', endsTurn: true,
          });
          this.sessions.close(session.id, 'notice sent');
          return;

        case 'isolated':
          // A stranger gets a session with a named baseline grant and a small
          // budget -- never the owner's authority.
          session = this.sessions.openIsolated({
            title: `unknown: ${m.displayName}`, reason: 'channel_unknown_sender',
            baseline: binding.baseline, grant: this.baselineGrant(binding.baseline),
            budget: { usd: Math.min(binding.budget.usd, 0.05),
                      toolCalls: Math.min(binding.budget.toolCalls, 5),
                      wallMs: 60_000 },
            channelId: m.channelId, principalRef: m.principalRef,
          });
          break;
      }
    }

    this.route(session.id, m);

    const adapter = this.channels.get(m.channelId);
    await adapter?.presence?.(m.threadRef ?? session.id, 'typing').catch(() => {});

    const emit = (kind: 'text' | 'markdown' | 'status' | 'error' | 'tool_call',
                  body: string, endsTurn = false): void => {
      this.outbox.append({ sessionId: session.id, channelId: m.channelId, kind, body, endsTurn });
    };

    try {
      // 4-5. The handler is responsible for putting `m.text` through quarantine.
      // It receives the message rather than a prompt so that the untrusted text
      // is never assembled into one by this layer.
      await this.handleTurn({ session, message: m, emit });
    } catch (e) {
      this.ledger.append({
        actor: 'router', kind: 'denial', labels: LabelSet.EMPTY, taskId: session.id as never,
        payload: { op: 'turn.error', channel: m.channelId, error: String(e) },
      });
      // The error text is a summary, never a raw exception: stack traces leak
      // paths, and an exception message can contain quarantined content.
      emit('error', 'Something went wrong handling that message. ' +
                    'Run `praxis log --kind denial` for detail.', true);
    } finally {
      await adapter?.presence?.(m.threadRef ?? session.id, 'idle').catch(() => {});
      if (session.kind === 'isolated') this.sessions.close(session.id, 'turn complete');
    }
  }

  /**
   * Run a turn for a source that is not a channel message: a cron job, a webhook,
   * a CLI invocation.
   *
   * Reuses the SAME turn handler rather than adding a second path. A scheduler
   * that called the model directly would sit outside quarantine, and the first
   * job that summarised a downloaded file would reopen the boundary the rest of
   * the system maintains.
   *
   * The text is marked `world_untrusted` even when the operator wrote it in
   * their own config, because what a prompt pulls IN is not under their control.
   */
  async runIsolatedTurn(args: {
    session: Session;
    text: string;
    channelId: string;
    origin: string;
    emit: (kind: 'text' | 'markdown' | 'status' | 'error' | 'tool_call',
           body: string, endsTurn?: boolean) => void;
  }): Promise<void> {
    const message: InboundMessage = {
      channelId: args.channelId,
      kind: 'cli',
      principalRef: `system:${args.origin}`,
      displayName: args.origin,
      text: args.text,
      attachments: [],
      externalId: `${args.origin}:${Date.now()}`,
      receivedAt: Date.now(),
      isDirect: true,
    };

    this.route(args.session.id, message);

    this.ledger.append({
      actor: `system:${args.origin}`, kind: 'intent', labels: labelsForInbound(),
      taskId: args.session.id as never,
      payload: { op: 'isolated.turn', origin: args.origin, channel: args.channelId,
                 bytes: args.text.length },
    });

    await this.handleTurn({ session: args.session, message, emit: args.emit });
  }

  private route(sessionId: string, m: InboundMessage): void {
    this.sessionToChannel.set(sessionId, {
      channelId: m.channelId,
      threadRef: m.threadRef ?? m.principalRef,
    });
  }

  /** Where a session's output goes. Used by the outbox delivery function. */
  routeFor(sessionId: string): { channelId: string; threadRef: string } | undefined {
    return this.sessionToChannel.get(sessionId);
  }
}
