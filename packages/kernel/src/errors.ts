export class PraxisError extends Error {
  constructor(message: string, readonly cause_?: unknown) { super(message); }
}

export class KernelFault extends PraxisError {
  override readonly name = 'KernelFault';
}

/** Thrown when an invariant that must hold structurally is violated.
 *  These are never recoverable: they indicate a bug in the kernel itself. */
export class InvariantViolation extends PraxisError {
  override readonly name = 'InvariantViolation';
  constructor(readonly invariant: 'I1_no_ambient_authority' | 'I2_monotone_taint' | 'I3_replayable' | 'I4_no_self_grant', detail: string) {
    super(`${invariant} violated: ${detail}`);
  }
}

export class EffectDenied extends PraxisError {
  override readonly name = 'EffectDenied';
  constructor(readonly reason: string, readonly stage: 'capability' | 'firewall' | 'policy' | 'approval' | 'budget') {
    super(`effect denied at ${stage}: ${reason}`);
  }
}

export class QuarantineBreach extends PraxisError {
  override readonly name = 'QuarantineBreach';
}
