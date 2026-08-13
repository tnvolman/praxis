/**
 * Capability tokens: macaroon-style HMAC chains.
 *
 * INVARIANT I1 (no ambient authority). Properties that matter:
 *
 *   - Attenuation is OFFLINE: any holder appends a caveat and re-HMACs with the
 *     current signature as key. No round trip to Warden.
 *   - Attenuation is ONE-WAY: producing a signature for a caveat list that is a
 *     *prefix* of the current one requires the root key. Widening is a forgery.
 *   - Verification requires the root key, held only by Warden (sealed at rest).
 *
 * A leaked worker token is worth almost nothing: it is already narrowed to one
 * resource, one verb set, minutes of validity, a call budget, and depth 0.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export type Verb = 'read' | 'write' | 'append' | 'delete' | 'execute' | 'send' | 'grant';

export type Caveat =
  | { t: 'resource'; patterns: string[] }
  | { t: 'verb'; verbs: Verb[] }
  | { t: 'expires'; atMs: number }
  | { t: 'calls'; max: number }
  | { t: 'depth'; max: number }
  | { t: 'labels'; allowed: string[] }
  | { t: 'usd'; max: number }
  | { t: 'approval'; required: boolean }
  | { t: 'task'; id: string };

export interface TokenWire {
  readonly v: 1;
  readonly rootId: string;
  readonly caveats: readonly Caveat[];
  readonly sig: string;
}

export class CapabilityError extends Error {
  override readonly name = 'CapabilityError';
  constructor(
    message: string,
    readonly code:
      | 'forged'
      | 'expired'
      | 'resource_denied'
      | 'verb_denied'
      | 'depth_exhausted'
      | 'calls_exhausted'
      | 'label_denied'
      | 'budget_exhausted'
      | 'unknown_root',
  ) {
    super(message);
  }
}

function canon(c: Caveat): string {
  // Deterministic encoding: signature must not depend on key order.
  const keys = Object.keys(c).sort();
  return JSON.stringify(keys.map((k) => [k, (c as Record<string, unknown>)[k]]));
}

function chain(rootKey: Buffer, rootId: string, caveats: readonly Caveat[]): Buffer {
  let sig = createHmac('sha256', rootKey).update(rootId).digest();
  for (const c of caveats) {
    sig = createHmac('sha256', sig).update(canon(c)).digest();
  }
  return sig;
}

/**
 * A capability token. Holders can attenuate but not inspect the root key and
 * not widen. `attenuate` is pure and allocation-only -- no I/O, no Warden call.
 */
export class Capability {
  private constructor(
    readonly rootId: string,
    readonly caveats: readonly Caveat[],
    private readonly sig: Buffer,
  ) {
    Object.freeze(this.caveats);
    Object.freeze(this);
  }

  /** Warden-only: mint a fresh root. */
  static mintRoot(rootKey: Buffer, rootId: string = randomBytes(12).toString('hex')): Capability {
    return new Capability(rootId, [], chain(rootKey, rootId, []));
  }

  static fromWire(w: TokenWire): Capability {
    if (w.v !== 1) throw new CapabilityError(`unsupported token version ${w.v}`, 'forged');
    return new Capability(w.rootId, w.caveats, Buffer.from(w.sig, 'base64url'));
  }

  toWire(): TokenWire {
    return { v: 1, rootId: this.rootId, caveats: this.caveats, sig: this.sig.toString('base64url') };
  }

  /**
   * Append caveats. The new signature is HMAC(prevSig, caveat) -- computable by
   * any holder, and irreversible without the root key.
   */
  attenuate(...added: readonly Caveat[]): Capability {
    let sig = this.sig;
    for (const c of added) sig = createHmac('sha256', sig).update(canon(c)).digest();
    return new Capability(this.rootId, [...this.caveats, ...added], sig);
  }

  /** Warden-only. Constant-time compare; a mismatch is a forgery, not a miss. */
  verifySignature(rootKey: Buffer): boolean {
    const expect = chain(rootKey, this.rootId, this.caveats);
    return expect.length === this.sig.length && timingSafeEqual(expect, this.sig);
  }

  // ---- caveat accessors: the *narrowest* value always wins ----

  get expiresAtMs(): number {
    let min = Number.POSITIVE_INFINITY;
    for (const c of this.caveats) if (c.t === 'expires') min = Math.min(min, c.atMs);
    return min;
  }

  get maxCalls(): number {
    let min = Number.POSITIVE_INFINITY;
    for (const c of this.caveats) if (c.t === 'calls') min = Math.min(min, c.max);
    return min;
  }

  get maxDepth(): number {
    let min = Number.POSITIVE_INFINITY;
    for (const c of this.caveats) if (c.t === 'depth') min = Math.min(min, c.max);
    return min;
  }

  get maxUsd(): number {
    let min = Number.POSITIVE_INFINITY;
    for (const c of this.caveats) if (c.t === 'usd') min = Math.min(min, c.max);
    return min;
  }

  get requiresApproval(): boolean {
    return this.caveats.some((c) => c.t === 'approval' && c.required);
  }

  get taskId(): string | undefined {
    for (const c of this.caveats) if (c.t === 'task') return c.id;
    return undefined;
  }

  /** Intersection across every `resource` caveat. Later caveats can only narrow. */
  permitsResource(resource: string): boolean {
    const groups = this.caveats.filter((c): c is Extract<Caveat, { t: 'resource' }> => c.t === 'resource');
    if (groups.length === 0) return false; // fail closed: no grant means no access
    return groups.every((g) => g.patterns.some((p) => globMatch(p, resource)));
  }

  permitsVerb(verb: Verb): boolean {
    const groups = this.caveats.filter((c): c is Extract<Caveat, { t: 'verb' }> => c.t === 'verb');
    if (groups.length === 0) return false;
    return groups.every((g) => g.verbs.includes(verb));
  }

  /** Labels the bearer may touch. Empty across all caveats => nothing. */
  permittedLabels(): string[] {
    const groups = this.caveats.filter((c): c is Extract<Caveat, { t: 'labels' }> => c.t === 'labels');
    if (groups.length === 0) return [];
    return groups.reduce<string[]>(
      (acc, g) => acc.filter((l) => g.allowed.includes(l)),
      [...(groups[0]?.allowed ?? [])],
    );
  }

  /**
   * Structural subset check used to assert the delegation invariant:
   * a child token's caveat list must extend the parent's, never replace it.
   */
  isDescendantOf(parent: Capability): boolean {
    if (parent.rootId !== this.rootId) return false;
    if (parent.caveats.length > this.caveats.length) return false;
    return parent.caveats.every((c, i) => canon(c) === canon(this.caveats[i]!));
  }

  describe(): string {
    return this.caveats.map((c) => `${c.t}(${canon(c)})`).join(' ∧ ');
  }
}

/** `mail:*` matches `mail:work`; `fs:read:~/Docs/**` matches nested paths. */
export function globMatch(pattern: string, value: string): boolean {
  if (pattern === '*' || pattern === '**') return true;
  const rx = new RegExp(
    '^' +
      pattern
        .split(/(\*\*|\*)/)
        .map((part) => (part === '**' ? '.*' : part === '*' ? '[^:]*' : escapeRe(part)))
        .join('') +
      '$',
  );
  return rx.test(value);
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
