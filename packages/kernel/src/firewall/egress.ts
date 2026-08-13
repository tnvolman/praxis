/**
 * Egress firewall.
 *
 * The backstop. Assume the planner is fully compromised, the model is
 * adversarial, and every upstream check has been bypassed. Exfiltration still
 * requires an outbound channel, and every outbound channel is checked here:
 *
 *      DENY if  label(payload) ⊄ allowed_labels(destination)
 *
 * This check never consults a model. It is pure code over a lattice, so there is
 * no prompt that talks it out of a denial.
 */

import { LabelSet, type Label, labelCovers, parseLabel } from '../labels.js';
import type { Ledger } from '../ledger/ledger.js';
import { EffectDenied } from '../errors.js';

export type SinkKind = 'network' | 'filesystem' | 'channel' | 'process' | 'display' | 'model';

export interface Sink {
  readonly id: string;
  readonly kind: SinkKind;
  /** Labels permitted to reach this sink. Wildcards allowed: `personal:*`. */
  readonly allows: readonly Label[];
  /** For network sinks: exact hosts. No wildcards -- a wildcard host is a hole. */
  readonly hosts?: readonly string[];
  /** Does data leave the device? Forces `local_only` label checks. */
  readonly egressesDevice: boolean;
  /** Can a third party observe the result? Feeds the risk score. */
  readonly externallyVisible: boolean;
}

export interface EgressRequest {
  readonly sinkId: string;
  readonly host?: string | undefined;
  readonly labels: LabelSet;
  readonly byteEstimate: number;
  readonly taskId?: string | undefined;
  readonly purpose: string;
}

export type EgressVerdict =
  | { readonly allow: true; readonly sink: Sink }
  | { readonly allow: false; readonly reason: string;
      readonly code: 'unknown_sink' | 'label_denied' | 'host_denied' | 'local_only'
        | 'tainted_to_external' | 'rate_limited' | 'panic'; readonly blocked?: readonly Label[] };

interface RateState { windowStart: number; bytes: number; calls: number }

export interface FirewallLimits {
  readonly maxBytesPerMinute: number;
  readonly maxCallsPerMinute: number;
}

export class EgressFirewall {
  private readonly sinks = new Map<string, Sink>();
  private readonly rates = new Map<string, RateState>();
  private panicked = false;

  constructor(
    private readonly ledger: Ledger,
    private readonly limits: FirewallLimits = { maxBytesPerMinute: 8 * 1024 * 1024, maxCallsPerMinute: 240 },
  ) {}

  register(sink: Sink): this {
    if (sink.kind === 'network' && (sink.hosts?.some((h) => h.includes('*')) ?? false)) {
      throw new Error(`sink '${sink.id}': wildcard hosts are not permitted (a wildcard host is a hole)`);
    }
    this.sinks.set(sink.id, Object.freeze({ ...sink }));
    return this;
  }

  panic(reason: string): void {
    this.panicked = true;
    this.ledger.append({
      actor: 'kernel', kind: 'panic', labels: LabelSet.EMPTY,
      payload: { op: 'firewall.panic', reason },
    });
  }

  clearPanic(byHuman: string): void {
    this.panicked = false;
    this.ledger.append({
      actor: byHuman, kind: 'panic', labels: LabelSet.EMPTY,
      payload: { op: 'firewall.panic_cleared' },
    });
  }

  /**
   * The check. Order matters: cheapest and most absolute denials first, so a
   * flood of hostile requests costs almost nothing to reject.
   */
  check(req: EgressRequest): EgressVerdict {
    const verdict = this.evaluate(req);
    if (!verdict.allow) {
      this.ledger.append({
        actor: 'kernel',
        kind: 'denial',
        labels: req.labels,
        taskId: req.taskId as never,
        payload: {
          op: 'egress.denied',
          sink: req.sinkId,
          host: req.host ?? null,
          code: verdict.code,
          reason: verdict.reason,
          blocked: verdict.blocked ?? [],
          purpose: req.purpose,
        },
      });
    }
    return verdict;
  }

  /** Throwing variant for use inside the kernel's effect path. */
  enforce(req: EgressRequest): Sink {
    const v = this.check(req);
    if (!v.allow) throw new EffectDenied(`${v.code}: ${v.reason}`, 'firewall');
    return v.sink;
  }

  private evaluate(req: EgressRequest): EgressVerdict {
    if (this.panicked) {
      return { allow: false, code: 'panic', reason: 'firewall is in panic state; effectors frozen' };
    }

    const sink = this.sinks.get(req.sinkId);
    if (!sink) {
      return { allow: false, code: 'unknown_sink', reason: `sink '${req.sinkId}' is not registered` };
    }

    // Host allowlist for network sinks. Exact match only.
    if (sink.kind === 'network') {
      const host = req.host?.toLowerCase();
      if (!host || !(sink.hosts ?? []).some((h) => h.toLowerCase() === host)) {
        return {
          allow: false, code: 'host_denied',
          reason: `host '${req.host ?? '<none>'}' not in allowlist for sink '${sink.id}'`,
        };
      }
    }

    // `secret:*` never leaves the device, regardless of sink allowances.
    if (sink.egressesDevice && req.labels.maxSensitivity === 'secret') {
      return {
        allow: false, code: 'local_only',
        reason: `payload carries secret:* labels and sink '${sink.id}' leaves the device`,
      };
    }

    // The lattice check.
    const flow = req.labels.canFlowTo(sink.allows);
    if (!flow.ok) {
      return {
        allow: false, code: 'label_denied', blocked: flow.blocked,
        reason: `labels [${flow.blocked.join(', ')}] may not flow to sink '${sink.id}' ` +
                `(allows [${sink.allows.join(', ')}])`,
      };
    }

    // Tainted content must not reach an externally visible sink without an
    // explicit declassification. Stops the reflect-attacker-content-outward
    // exfiltration pattern.
    if (req.labels.isTainted && sink.externallyVisible) {
      return {
        allow: false, code: 'tainted_to_external',
        reason: `world_untrusted payload may not reach externally visible sink '${sink.id}' ` +
                `without explicit declassification`,
      };
    }

    const rate = this.tickRate(sink.id, req.byteEstimate);
    if (rate.bytes > this.limits.maxBytesPerMinute) {
      return { allow: false, code: 'rate_limited',
               reason: `sink '${sink.id}' exceeded ${this.limits.maxBytesPerMinute} B/min` };
    }
    if (rate.calls > this.limits.maxCallsPerMinute) {
      return { allow: false, code: 'rate_limited',
               reason: `sink '${sink.id}' exceeded ${this.limits.maxCallsPerMinute} calls/min` };
    }

    return { allow: true, sink };
  }

  /**
   * Explicit declassification. Requires a human principal and is always logged
   * with a justification. This is the only way labels are ever removed, and the
   * UX around it is as security-critical as the firewall itself.
   */
  declassify(args: {
    labels: LabelSet;
    drop: readonly string[];
    byHuman: string;
    justification: string;
  }): LabelSet {
    const keep = [...args.labels.labels].filter(
      (l) => !args.drop.some((d) => labelCovers(parseLabel(d), l)),
    );
    this.ledger.append({
      actor: args.byHuman,
      kind: 'approval',
      labels: args.labels,
      payload: {
        op: 'declassify', dropped: args.drop, justification: args.justification,
        from: args.labels.toJSON(), to: keep,
      },
    });
    // Provenance is NOT laundered: user_direct is the strongest it can become,
    // and only a human action can move it there.
    return LabelSet.of(keep, 'user_direct');
  }

  private tickRate(sinkId: string, bytes: number): RateState {
    const now = Date.now();
    const cur = this.rates.get(sinkId);
    if (!cur || now - cur.windowStart > 60_000) {
      const fresh = { windowStart: now, bytes, calls: 1 };
      this.rates.set(sinkId, fresh);
      return fresh;
    }
    cur.bytes += bytes;
    cur.calls += 1;
    return cur;
  }

  list(): readonly Sink[] {
    return [...this.sinks.values()];
  }
}

/** Default sink set. Deliberately restrictive: everything must be added on purpose. */
export function defaultSinks(): Sink[] {
  return [
    { id: 'display:console', kind: 'display', allows: ['public:*', 'personal:*', 'confidential:*', 'secret:*'],
      egressesDevice: false, externallyVisible: false },
    { id: 'fs:workspace', kind: 'filesystem', allows: ['public:*', 'personal:*', 'confidential:*'],
      egressesDevice: false, externallyVisible: false },
    // Even a local SQL query is a sink: handle dereference for it is mediated
    // and logged like any other flow.
    { id: 'db:local', kind: 'filesystem', allows: ['public:*', 'personal:*', 'confidential:*', 'secret:*'],
      egressesDevice: false, externallyVisible: false },
    { id: 'model:local', kind: 'model', allows: ['public:*', 'personal:*', 'confidential:*', 'secret:*'],
      egressesDevice: false, externallyVisible: false },
    // Remote models are an egress. `secret:*` is structurally excluded above.
    { id: 'model:remote', kind: 'model', allows: ['public:*', 'personal:*'],
      egressesDevice: true, externallyVisible: false },
    // Subprocesses stay on-device but are externally invisible only in the
    // network sense: a command can still touch anything its own permissions
    // allow, which is why shell tools are irreversible and gated on approval.
    { id: 'process:local', kind: 'process', allows: ['public:*', 'personal:*', 'confidential:*'],
      egressesDevice: false, externallyVisible: false },
    { id: 'channel:owner', kind: 'channel', allows: ['public:*', 'personal:*', 'confidential:*', 'secret:*'],
      egressesDevice: false, externallyVisible: false },
    { id: 'mail:outbound', kind: 'network', allows: ['public:*', 'personal:contacts'],
      hosts: ['smtp.fastmail.com'], egressesDevice: true, externallyVisible: true },
  ];
}
