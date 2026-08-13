/**
 * Skill manifest + the static import verification that makes declared
 * permissions ENFORCEABLE rather than documentary.
 *
 * A WebAssembly module's imports are statically enumerable from the binary:
 *
 *      WebAssembly.Module.imports(module) -> [{ module, name, kind }, ...]
 *
 * So at install time we can PROVE that a skill declaring `fs:read:~/Documents`
 * contains no import capable of opening a socket. Then at instantiation we
 * supply only the granted host functions, so an undeclared import is a LinkError
 * before a single guest instruction executes.
 *
 * Two independent enforcements: static (install) and linkage (instantiate).
 * A dynamic-language plugin cannot offer either -- `require('net')` is a runtime
 * property of a language with reflection and eval, and is not decidable.
 */

import { z } from 'zod';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';

export const HOST_MODULE = 'praxis_host';

/**
 * The complete host surface. Every entry maps a host function to the capability
 * that authorises it. This table IS the security boundary: a function absent
 * here cannot be provided to any guest.
 */
export const HOST_FUNCTIONS = {
  log:        { cap: null,             tier: 0, desc: 'structured logging (always available)' },
  now_ms:     { cap: null,             tier: 0, desc: 'coarse clock, 1s granularity' },
  random:     { cap: null,             tier: 0, desc: 'CSPRNG bytes' },
  mem_get:    { cap: 'memory:read',    tier: 1, desc: 'read own memory namespace' },
  mem_put:    { cap: 'memory:write',   tier: 1, desc: 'write own memory namespace' },
  fs_read:    { cap: 'fs:read',        tier: 2, desc: 'read a granted path' },
  fs_write:   { cap: 'fs:write',       tier: 2, desc: 'write a granted path' },
  http_fetch: { cap: 'net:https',      tier: 2, desc: 'HTTPS via the mediating egress proxy' },
  proc_spawn: { cap: 'shell:execute',  tier: 3, desc: 'spawn a process (microVM tier only)' },
  cred_get:   { cap: 'cred:read',      tier: 4, desc: 'DANGEROUS: raw credential read' },
} as const satisfies Record<string, { cap: string | null; tier: number; desc: string }>;

export type HostFunctionName = keyof typeof HOST_FUNCTIONS;

export const TRUST_LEVELS = ['first_party', 'verified', 'community', 'local_dev'] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

/** Ceilings by trust level. Community code cannot request credentials, period. */
export const TRUST_CEILING: Record<TrustLevel, { maxTier: number; forbidden: readonly string[] }> = {
  first_party: { maxTier: 4, forbidden: [] },
  verified:    { maxTier: 3, forbidden: ['cred:read'] },
  community:   { maxTier: 1, forbidden: ['cred:read', 'shell:execute', 'fs:write', 'net:https'] },
  local_dev:   { maxTier: 3, forbidden: ['cred:read'] },
};

export const CapabilityRequest = z.object({
  cap: z.string(),
  scope: z.union([z.string(), z.array(z.string())]).default('*'),
  /** Shown to the user verbatim at install. An empty justification fails validation. */
  why: z.string().min(8),
  reversible: z.boolean().default(false),
});
export type CapabilityRequest = z.infer<typeof CapabilityRequest>;

export const SkillManifest = z.object({
  skill: z.object({
    name: z.string().regex(/^[a-z][a-z0-9-]*$/),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
    publisher: z.string(),
    trust: z.enum(TRUST_LEVELS),
    runtime: z.enum(['wasm', 'container', 'microvm']),
    content_hash: z.string().optional(),
    signature: z.string().optional(),
  }),
  capabilities: z.object({
    required: z.array(CapabilityRequest).default([]),
    forbidden: z.array(z.string()).default([]),
  }),
  dataflow: z.object({
    reads: z.array(z.string()).default([]),
    emits: z.array(z.string()).default([]),
    egress: z.array(z.string()).default([]),
    max_sensitivity: z.enum(['public', 'personal', 'confidential', 'secret']).default('personal'),
  }),
  limits: z.object({
    memory_mb: z.number().int().min(1).max(4096).default(64),
    fuel: z.number().int().min(1_000).default(50_000_000),
    wall_clock_ms: z.number().int().min(10).max(300_000).default(5_000),
    net_bytes: z.number().int().min(0).default(1_048_576),
  }),
  effects: z.object({
    side_effect_class: z.enum(['pure', 'local_mutating', 'external_mutating', 'irreversible']),
    reversible: z.boolean(),
    preview: z.string().optional(),
    compensate: z.string().optional(),
  }),
  eval: z.object({
    suite: z.string().optional(),
    min_pass: z.number().min(0).max(1).default(0.95),
  }).default({ min_pass: 0.95 }),
});
export type SkillManifest = z.infer<typeof SkillManifest>;

export interface ImportRecord {
  readonly module: string;
  readonly name: string;
  readonly kind: string;
}

export type VerificationResult =
  | { readonly ok: true; readonly imports: readonly ImportRecord[]; readonly grantedHostFns: readonly HostFunctionName[];
      readonly contentHash: string; readonly tier: number }
  | { readonly ok: false; readonly violations: readonly string[]; readonly imports: readonly ImportRecord[] };

/**
 * INSTALL-TIME STATIC VERIFICATION.
 *
 * Fails the install when the binary imports a host function whose capability the
 * manifest did not declare. This is the check that turns a permission list from
 * a promise into a proof.
 */
export async function verifySkillBinary(
  wasmBytes: Uint8Array,
  manifest: SkillManifest,
): Promise<VerificationResult> {
  const violations: string[] = [];
  const contentHash = 'blake3:' + bytesToHex(blake3(wasmBytes, { dkLen: 32 }));

  if (manifest.skill.content_hash && manifest.skill.content_hash !== contentHash) {
    violations.push(
      `content hash mismatch: manifest declares ${manifest.skill.content_hash}, binary is ${contentHash}`,
    );
  }

  let module: WebAssembly.Module;
  try {
    module = await WebAssembly.compile(wasmBytes as BufferSource);
  } catch (e) {
    return { ok: false, violations: [`not a valid wasm module: ${String(e)}`], imports: [] };
  }

  const imports: ImportRecord[] = WebAssembly.Module.imports(module).map((i) => ({
    module: i.module, name: i.name, kind: i.kind,
  }));

  const declaredCaps = new Set(manifest.capabilities.required.map((c) => c.cap.split(':').slice(0, 2).join(':')));
  const forbidden = new Set(manifest.capabilities.forbidden);
  const ceiling = TRUST_CEILING[manifest.skill.trust];
  const granted: HostFunctionName[] = [];
  let maxTier = 0;

  for (const imp of imports) {
    if (imp.module !== HOST_MODULE) {
      violations.push(
        `import from unknown module '${imp.module}' (only '${HOST_MODULE}' may be imported); ` +
          `this binary expects a host surface Praxis does not provide`,
      );
      continue;
    }

    const spec = (HOST_FUNCTIONS as Record<string, { cap: string | null; tier: number; desc: string } | undefined>)[imp.name];
    if (!spec) {
      violations.push(`imports unknown host function '${imp.name}' -- not in the host surface`);
      continue;
    }

    maxTier = Math.max(maxTier, spec.tier);

    if (spec.cap === null) {
      granted.push(imp.name as HostFunctionName);
      continue;
    }

    // *** The load-bearing check. ***
    if (!declaredCaps.has(spec.cap)) {
      violations.push(
        `UNDECLARED IMPORT: binary imports '${imp.name}' which requires capability '${spec.cap}', ` +
          `but the manifest does not declare it. Declared: [${[...declaredCaps].join(', ')}].`,
      );
      continue;
    }

    if (forbidden.has(spec.cap)) {
      violations.push(`imports '${imp.name}' requiring '${spec.cap}', which the manifest itself forbids`);
      continue;
    }

    if (ceiling.forbidden.includes(spec.cap)) {
      violations.push(
        `trust level '${manifest.skill.trust}' forbids capability '${spec.cap}' ` +
          `(required by import '${imp.name}')`,
      );
      continue;
    }

    granted.push(imp.name as HostFunctionName);
  }

  // Over-declaration is a warning-grade smell, surfaced as a violation so the
  // user is never shown a scarier permission list than the code justifies.
  const usedCaps = new Set(
    imports
      .filter((i) => i.module === HOST_MODULE)
      .map((i) => (HOST_FUNCTIONS as Record<string, { cap: string | null } | undefined>)[i.name]?.cap)
      .filter((c): c is string => !!c),
  );
  for (const c of declaredCaps) {
    if (!usedCaps.has(c)) {
      violations.push(
        `OVER-DECLARED: manifest requests '${c}' but no import in the binary uses it. ` +
          `Remove it so the user is not asked for authority the code cannot exercise.`,
      );
    }
  }

  if (maxTier > ceiling.maxTier) {
    violations.push(
      `binary needs sandbox tier ${maxTier} but trust level '${manifest.skill.trust}' caps at ${ceiling.maxTier}`,
    );
  }

  const requiredExports = ['alloc', 'dealloc', 'execute'];
  const exportNames = new Set(WebAssembly.Module.exports(module).map((e) => e.name));
  for (const r of requiredExports) {
    if (!exportNames.has(r)) violations.push(`missing required export '${r}'`);
  }
  if (manifest.effects.reversible && !exportNames.has(manifest.effects.compensate ?? 'compensate')) {
    violations.push(`declares reversible:true but exports no compensator`);
  }
  if (!exportNames.has(manifest.effects.preview ?? 'preview') &&
      manifest.effects.side_effect_class !== 'pure') {
    violations.push(`non-pure skill must export a 'preview' entrypoint`);
  }

  if (violations.length) return { ok: false, violations, imports };
  return { ok: true, imports, grantedHostFns: granted, contentHash, tier: maxTier };
}

export function parseManifest(raw: unknown): SkillManifest {
  return SkillManifest.parse(raw);
}
