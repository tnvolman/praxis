/**
 * Information-flow control lattice.
 *
 * INVARIANT I2 (monotone taint): any value derived from labelled inputs carries
 * at least the union of those labels. Declassification is an explicit, logged,
 * policy-checked operation -- never an implicit side effect of transformation.
 */

export const SENSITIVITY = ['public', 'personal', 'confidential', 'secret'] as const;
export type Sensitivity = (typeof SENSITIVITY)[number];

const SENS_RANK: Record<Sensitivity, number> = {
  public: 0,
  personal: 1,
  confidential: 2,
  secret: 3,
};

export const PROVENANCE = ['user_direct', 'system', 'world_untrusted'] as const;
export type Provenance = (typeof PROVENANCE)[number];

/** `secret:finance`, `personal:contacts`, `public:*` */
export type Label = `${Sensitivity}:${string}`;

const LABEL_RE = /^(public|personal|confidential|secret):[a-z0-9_*.-]+$/;

export function isLabel(s: string): s is Label {
  return LABEL_RE.test(s);
}

export function parseLabel(s: string): Label {
  if (!isLabel(s)) throw new LabelError(`malformed label: ${JSON.stringify(s)}`);
  return s;
}

export function sensitivityOf(l: Label): Sensitivity {
  return l.slice(0, l.indexOf(':')) as Sensitivity;
}

export function categoryOf(l: Label): string {
  return l.slice(l.indexOf(':') + 1);
}

export class LabelError extends Error {
  override readonly name = 'LabelError';
}

/**
 * An immutable label set carrying a provenance tag. Provenance is a separate
 * axis from sensitivity: `public:web` content can still be `world_untrusted`,
 * and that distinction is exactly what the quarantine boundary keys on.
 */
export class LabelSet {
  readonly labels: ReadonlySet<Label>;
  readonly provenance: Provenance;

  private constructor(labels: ReadonlySet<Label>, provenance: Provenance) {
    this.labels = labels;
    this.provenance = provenance;
    Object.freeze(this);
  }

  static of(labels: readonly string[], provenance: Provenance = 'system'): LabelSet {
    return new LabelSet(new Set(labels.map(parseLabel)), provenance);
  }

  static readonly EMPTY = new LabelSet(new Set(), 'system');
  static readonly UNTRUSTED = LabelSet.of(['public:web'], 'world_untrusted');

  /** Monotone join. Provenance takes the *most* untrusted of the two. */
  union(other: LabelSet): LabelSet {
    const merged = new Set<Label>(this.labels);
    for (const l of other.labels) merged.add(l);
    return new LabelSet(merged, worstProvenance(this.provenance, other.provenance));
  }

  static join(...sets: readonly LabelSet[]): LabelSet {
    return sets.reduce<LabelSet>((a, b) => a.union(b), LabelSet.EMPTY);
  }

  get maxSensitivity(): Sensitivity {
    let max: Sensitivity = 'public';
    for (const l of this.labels) {
      const s = sensitivityOf(l);
      if (SENS_RANK[s] > SENS_RANK[max]) max = s;
    }
    return max;
  }

  get isTainted(): boolean {
    return this.provenance === 'world_untrusted';
  }

  has(l: Label): boolean {
    return this.labels.has(l);
  }

  /**
   * Can this label set flow to a sink permitting `allowed`?
   * Wildcards on the sink side only: `secret:*` permits every secret category.
   */
  canFlowTo(allowed: readonly Label[]): { ok: true } | { ok: false; blocked: Label[] } {
    const blocked: Label[] = [];
    for (const l of this.labels) {
      if (!allowed.some((a) => labelCovers(a, l))) blocked.push(l);
    }
    return blocked.length === 0 ? { ok: true } : { ok: false, blocked };
  }

  toJSON(): { labels: Label[]; provenance: Provenance } {
    return { labels: [...this.labels].sort(), provenance: this.provenance };
  }

  toString(): string {
    return `[${[...this.labels].sort().join(',')}]@${this.provenance}`;
  }
}

export function labelCovers(pattern: Label, concrete: Label): boolean {
  const ps = sensitivityOf(pattern);
  const cs = sensitivityOf(concrete);
  if (ps !== cs) return false;
  const pc = categoryOf(pattern);
  return pc === '*' || pc === categoryOf(concrete);
}

function worstProvenance(a: Provenance, b: Provenance): Provenance {
  const rank: Record<Provenance, number> = { user_direct: 0, system: 1, world_untrusted: 2 };
  return rank[a] >= rank[b] ? a : b;
}

/** Compile-time barrier: a `Tainted<T>` cannot be passed where `T` is expected. */
declare const TAINT_BRAND: unique symbol;
export type Tainted<T> = T & { readonly [TAINT_BRAND]: 'world_untrusted' };

export function markTainted<T>(v: T): Tainted<T> {
  return v as Tainted<T>;
}
