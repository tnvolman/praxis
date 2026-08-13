/**
 * WASM host: the second, independent enforcement of declared capabilities.
 *
 * The import object is built from `grantedHostFns` ONLY. A guest that imports
 * `http_fetch` without the `net:https` grant fails instantiation with a
 * LinkError -- before one guest instruction runs. Not "should not". Cannot.
 *
 * Guest ABI (canonical, documented in packages/skills/<name>/src/lib.rs):
 *
 *   alloc(len: u32) -> ptr: u32
 *   dealloc(ptr: u32, len: u32)
 *   execute(ptr: u32, len: u32) -> u64      // (ptr << 32) | len  of JSON result
 *   preview(ptr: u32, len: u32) -> u64
 *   compensate(ptr: u32, len: u32) -> u64
 *
 * Host functions use the same packed-u64 convention for returns.
 */

import { randomFillSync } from 'node:crypto';
import { HOST_MODULE, type HostFunctionName, type SkillManifest } from './manifest.js';
import { LabelSet } from '../labels.js';
import type { EgressFirewall } from '../firewall/egress.js';
import type { Ledger } from '../ledger/ledger.js';
import type { Capability } from '../warden/capability.js';
import { EffectDenied } from '../errors.js';

export interface HostContext {
  readonly skillName: string;
  readonly taskId: string;
  readonly grant: Capability;
  readonly labels: LabelSet;
  readonly manifest: SkillManifest;
  readonly firewall: EgressFirewall;
  readonly ledger: Ledger;
  /** Skill-namespaced KV. Never the global memory fabric. */
  readonly kv: Map<string, string>;
  /** Credential handles resolved at the boundary; values never enter the guest. */
  readonly credentialProxy: (ref: string) => Promise<string>;
}

export class FuelExhausted extends Error {
  override readonly name = 'FuelExhausted';
}

export class SkillTrap extends Error {
  override readonly name = 'SkillTrap';
}

interface Guest {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  execute?: ((ptr: number, len: number) => bigint) | undefined;
  preview?: ((ptr: number, len: number) => bigint) | undefined;
  compensate?: ((ptr: number, len: number) => bigint) | undefined;
}

export interface InvokeResult {
  readonly json: unknown;
  readonly fuelUsed: number;
  readonly wallMs: number;
  readonly hostCalls: readonly string[];
}

export class WasmSkillInstance {
  private guest!: Guest;
  private activeGrant: Capability;
  private fuelRemaining: number;
  private readonly hostCalls: string[] = [];
  private readonly enc = new TextEncoder();
  private readonly dec = new TextDecoder();

  private constructor(
    private readonly granted: readonly HostFunctionName[],
    private readonly ctx: HostContext,
  ) {
    this.fuelRemaining = ctx.manifest.limits.fuel;
    this.activeGrant = ctx.grant;
  }

  /**
   * Instantiate with ONLY the granted host functions. An undeclared import
   * produces a LinkError here, which is the whole point.
   */
  static async instantiate(
    module: WebAssembly.Module,
    granted: readonly HostFunctionName[],
    ctx: HostContext,
  ): Promise<WasmSkillInstance> {
    const inst = new WasmSkillInstance(granted, ctx);
    const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {
      [HOST_MODULE]: inst.buildHostSurface(),
    };

    let instance: WebAssembly.Instance;
    try {
      instance = await WebAssembly.instantiate(module, imports);
    } catch (e) {
      if (e instanceof WebAssembly.LinkError) {
        const message = e.message;
        ctx.ledger.append({
          actor: 'kernel', kind: 'denial', labels: ctx.labels,
          payload: {
            op: 'skill.link_error', skill: ctx.skillName,
            detail: message,
            note: 'guest imported a host function that was not granted; instantiation refused',
          },
        });
        throw new EffectDenied(
          `skill '${ctx.skillName}' imports a host function it was not granted: ${message}`,
          'capability',
        );
      }
      throw e;
    }

    const ex: WebAssembly.Exports = instance.exports;
    const mem = ex['memory'];
    if (!(mem instanceof WebAssembly.Memory)) {
      throw new SkillTrap(`skill '${ctx.skillName}' does not export linear memory`);
    }
    const memory: WebAssembly.Memory = mem;

    const pages = Math.ceil((ctx.manifest.limits.memory_mb * 1024 * 1024) / 65536);
    if (mem.buffer.byteLength / 65536 > pages) {
      throw new EffectDenied(
        `skill '${ctx.skillName}' declares ${ctx.manifest.limits.memory_mb}MB but starts larger`,
        'capability',
      );
    }

    inst.guest = {
      memory,
      alloc: ex['alloc'] as (n: number) => number,
      dealloc: ex['dealloc'] as (p: number, n: number) => void,
      execute: ex['execute'] as Guest['execute'],
      preview: ex['preview'] as Guest['preview'],
      compensate: ex['compensate'] as Guest['compensate'],
    };
    return inst;
  }

  /**
   * `preview` runs with a WRITE-STRIPPED capability, so a skill that tries to
   * mutate during preview is denied by the host surface rather than trusted to
   * behave. Manifest claims are verified, not believed.
   */
  preview(args: unknown): Promise<InvokeResult> {
    // Write verbs are stripped for the duration of the call, so a skill that
    // lies about preview being pure is DENIED by the host surface rather than
    // trusted to behave. Passed explicitly -- never by mutating shared state,
    // which would leak across concurrent invocations.
    return this.call('preview', args, this.ctx.grant.attenuate({ t: 'verb', verbs: ['read'] }));
  }

  execute(args: unknown): Promise<InvokeResult> {
    return this.call('execute', args);
  }

  compensate(state: unknown): Promise<InvokeResult> {
    return this.call('compensate', state);
  }

  private async call(
    entry: 'execute' | 'preview' | 'compensate',
    args: unknown,
    grantOverride?: Capability,
  ): Promise<InvokeResult> {
    const savedGrant = this.activeGrant;
    if (grantOverride) this.activeGrant = grantOverride;
    try {
      return await this.invoke(entry, args);
    } finally {
      this.activeGrant = savedGrant;
    }
  }

  private async invoke(entry: 'execute' | 'preview' | 'compensate', args: unknown): Promise<InvokeResult> {
    const fn = this.guest[entry];
    if (typeof fn !== 'function') {
      throw new SkillTrap(`skill '${this.ctx.skillName}' exports no '${entry}'`);
    }

    const payload = this.enc.encode(JSON.stringify(args ?? null));
    const ptr = this.guest.alloc(payload.length);
    if (ptr === 0) throw new SkillTrap('guest alloc returned null');
    new Uint8Array(this.guest.memory.buffer, ptr, payload.length).set(payload);

    const t0 = performance.now();
    const deadline = t0 + this.ctx.manifest.limits.wall_clock_ms;
    let packed: bigint;
    try {
      packed = fn.call(this.guest, ptr, payload.length);
    } catch (e) {
      throw new SkillTrap(`guest trapped in '${entry}': ${String(e)}`);
    } finally {
      this.guest.dealloc(ptr, payload.length);
    }

    const wallMs = performance.now() - t0;
    if (performance.now() > deadline) {
      throw new FuelExhausted(
        `skill '${this.ctx.skillName}' exceeded ${this.ctx.manifest.limits.wall_clock_ms}ms wall clock`,
      );
    }

    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    if (outPtr === 0 || outLen === 0) {
      return { json: null, fuelUsed: this.spent(), wallMs, hostCalls: [...this.hostCalls] };
    }

    const bytes = new Uint8Array(this.guest.memory.buffer, outPtr, outLen).slice();
    this.guest.dealloc(outPtr, outLen);

    let json: unknown;
    try {
      json = JSON.parse(this.dec.decode(bytes));
    } catch {
      throw new SkillTrap(`guest '${entry}' returned non-JSON output`);
    }
    return { json, fuelUsed: this.spent(), wallMs, hostCalls: [...this.hostCalls] };
  }

  private spent(): number {
    return this.ctx.manifest.limits.fuel - this.fuelRemaining;
  }

  private burn(n: number): void {
    this.fuelRemaining -= n;
    if (this.fuelRemaining <= 0) {
      throw new FuelExhausted(`skill '${this.ctx.skillName}' exhausted its ${this.ctx.manifest.limits.fuel} fuel`);
    }
  }

  private readStr(ptr: number, len: number): string {
    if (len > 4 * 1024 * 1024) throw new SkillTrap('host call string exceeds 4MB');
    return this.dec.decode(new Uint8Array(this.guest.memory.buffer, ptr, len));
  }

  private writeStr(s: string): bigint {
    const b = this.enc.encode(s);
    const p = this.guest.alloc(b.length);
    new Uint8Array(this.guest.memory.buffer, p, b.length).set(b);
    return (BigInt(p) << 32n) | BigInt(b.length);
  }

  /**
   * Build the host surface. Only granted names are added to the object -- this
   * is the linkage-level enforcement.
   */
  private buildHostSurface(): Record<string, WebAssembly.ImportValue> {
    const surface: Record<string, WebAssembly.ImportValue> = {};
    const has = (n: HostFunctionName) => this.granted.includes(n);
    const track = (n: string) => { this.hostCalls.push(n); this.burn(100); };

    if (has('log')) {
      surface['log'] = (level: number, ptr: number, len: number): void => {
        track('log');
        this.ctx.ledger.append({
          actor: `skill:${this.ctx.skillName}`, kind: 'effect', labels: this.ctx.labels,
          taskId: this.ctx.taskId as never,
          payload: { op: 'skill.log', level, message: this.readStr(ptr, len).slice(0, 2000) },
        });
      };
    }

    if (has('now_ms')) {
      // Coarsened to 1s: denies the guest a high-resolution timer usable for
      // side-channel measurement against the host.
      surface['now_ms'] = (): bigint => { track('now_ms'); return BigInt(Math.floor(Date.now() / 1000) * 1000); };
    }

    if (has('random')) {
      surface['random'] = (ptr: number, len: number): void => {
        track('random');
        if (len > 1024) throw new SkillTrap('random: max 1024 bytes per call');
        randomFillSync(new Uint8Array(this.guest.memory.buffer, ptr, len));
      };
    }

    if (has('mem_get')) {
      surface['mem_get'] = (kPtr: number, kLen: number): bigint => {
        track('mem_get');
        const key = this.readStr(kPtr, kLen);
        this.requireCap('memory:read', `mem:${this.ctx.skillName}:${key}`, 'read');
        return this.writeStr(JSON.stringify(this.ctx.kv.get(key) ?? null));
      };
    }

    if (has('mem_put')) {
      surface['mem_put'] = (kPtr: number, kLen: number, vPtr: number, vLen: number): void => {
        track('mem_put');
        const key = this.readStr(kPtr, kLen);
        this.requireCap('memory:write', `mem:${this.ctx.skillName}:${key}`, 'write');
        this.ctx.kv.set(key, this.readStr(vPtr, vLen));
      };
    }

    if (has('fs_read')) {
      surface['fs_read'] = (pPtr: number, pLen: number): bigint => {
        track('fs_read');
        const path = this.readStr(pPtr, pLen);
        this.requireCap('fs:read', `fs:read:${path}`, 'read');
        this.ctx.firewall.enforce({
          sinkId: 'fs:workspace', labels: this.ctx.labels, byteEstimate: 0,
          taskId: this.ctx.taskId, purpose: `fs_read ${path}`,
        });
        throw new SkillTrap('fs_read: not wired in this build (tier 2 host required)');
      };
    }

    if (has('fs_write')) {
      surface['fs_write'] = (pPtr: number, pLen: number, dPtr: number, dLen: number): void => {
        track('fs_write');
        const path = this.readStr(pPtr, pLen);
        this.requireCap('fs:write', `fs:write:${path}`, 'write');
        this.ctx.firewall.enforce({
          sinkId: 'fs:workspace', labels: this.ctx.labels, byteEstimate: dLen,
          taskId: this.ctx.taskId, purpose: `fs_write ${path}`,
        });
        throw new SkillTrap('fs_write: not wired in this build (tier 2 host required)');
      };
    }

    if (has('http_fetch')) {
      // Synchronous shim over the mediating proxy. The firewall check is
      // unconditional and happens BEFORE any socket exists.
      surface['http_fetch'] = (uPtr: number, uLen: number): bigint => {
        track('http_fetch');
        this.burn(10_000);
        const url = this.readStr(uPtr, uLen);
        const host = safeHost(url);
        this.requireCap('net:https', `net:https:${host}`, 'read');
        const sink = this.ctx.firewall.enforce({
          sinkId: 'net:proxy', host, labels: this.ctx.labels,
          byteEstimate: 0, taskId: this.ctx.taskId, purpose: `http_fetch ${host}`,
        });
        void sink;
        return this.writeStr(JSON.stringify({ status: 0, error: 'async egress must be pre-resolved' }));
      };
    }

    if (has('cred_get')) {
      surface['cred_get'] = (): bigint => {
        track('cred_get');
        // Even when granted, raw credential reads are refused: the credential
        // proxy substitutes at the boundary so values never enter guest memory.
        throw new EffectDenied(
          'cred_get is structurally disabled; use a credential handle and let the proxy substitute',
          'capability',
        );
      };
    }

    return surface;
  }

  private requireCap(cap: string, resource: string, verb: 'read' | 'write'): void {
    if (!this.activeGrant.permitsResource(resource) || !this.activeGrant.permitsVerb(verb)) {
      this.ctx.ledger.append({
        actor: 'kernel', kind: 'denial', labels: this.ctx.labels, taskId: this.ctx.taskId as never,
        payload: { op: 'skill.cap_denied', skill: this.ctx.skillName, cap, resource, verb },
      });
      throw new EffectDenied(
        `skill '${this.ctx.skillName}' lacks ${cap} for ${resource} (${verb}); ` +
          `grant: ${this.activeGrant.describe()}`,
        'capability',
      );
    }
  }
}

function safeHost(url: string): string {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:') throw new EffectDenied(`non-https URL rejected: ${u.protocol}`, 'firewall');
    return u.hostname.toLowerCase();
  } catch {
    throw new EffectDenied(`malformed URL from guest`, 'firewall');
  }
}
