/**
 * Praxis kernel entry point.
 *
 * Boot order is load-bearing: nothing that can produce an effect exists until
 * the Warden, the firewall, and the ledger are up. If any of the three fails to
 * initialize, the process exits rather than running degraded.
 */

import { readFileSync, mkdirSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { Cortex } from './memory/cortex.js';
import { Warden } from './warden/warden.js';
import { PolicyEngine } from './warden/policy.js';
import { EgressFirewall, defaultSinks, type Sink } from './firewall/egress.js';
import { HandleVault } from './handles/vault.js';
import { Kernel, type ApprovalBroker, type ApprovalRequest, type ApprovalResponse } from './kernel.js';
import { ModelRouter, DEFAULT_MODELS } from './models/router.js';
import { AnvilDemotionEngine } from './anvil/demote.js';
import { PlaybookEngine } from './playbook/engine.js';
import { QuarantineZone, type QuarantinedModel } from './planner/quarantine.js';
import { Planner, type PlanningModel } from './planner/planner.js';
import { LabelSet } from './labels.js';
import type { Capability } from './warden/capability.js';

export interface PraxisConfig {
  readonly dbPath: string;
  readonly policyPath: string;
  readonly rootKey?: Buffer;
  readonly extraSinks?: readonly Sink[];
}

export interface PraxisRuntime {
  readonly cortex: Cortex;
  readonly warden: Warden;
  readonly firewall: EgressFirewall;
  readonly vault: HandleVault;
  readonly kernel: Kernel;
  readonly router: ModelRouter;
  readonly anvil: AnvilDemotionEngine;
  readonly playbooks: PlaybookEngine;
  readonly quarantine: QuarantineZone;
  readonly planner: Planner;
  rootGrant(userId: string): Capability;
  shutdown(): void;
}

export function boot(
  cfg: PraxisConfig,
  models: { quarantined: QuarantinedModel; planning: PlanningModel },
  approvals: ApprovalBroker,
): PraxisRuntime {
  mkdirSync(cfg.dbPath.replace(/\/[^/]+$/, ''), { recursive: true });

  const cortex = new Cortex(cfg.dbPath);
  const ledger = cortex.ledger;

  const chain = ledger.verifyChain();
  if (!chain.ok) {
    throw new Error(
      `LEDGER TAMPER DETECTED at seq ${chain.brokenAt}. Refusing to start: the trajectory ` +
        `log is the source of truth for memory and replay, and it cannot be trusted.`,
    );
  }

  const policy = PolicyEngine.from(JSON.parse(readFileSync(cfg.policyPath, 'utf8')));
  const warden = new Warden(ledger, policy, cfg.rootKey ?? randomBytes(32));

  const firewall = new EgressFirewall(ledger);
  for (const s of defaultSinks()) firewall.register(s);
  for (const s of cfg.extraSinks ?? []) firewall.register(s);

  const vault = new HandleVault(ledger);
  const kernel = new Kernel(cortex, warden, firewall, vault, approvals);
  const router = new ModelRouter(DEFAULT_MODELS, firewall);
  const anvil = new AnvilDemotionEngine(cortex.db, ledger);
  const quarantine = new QuarantineZone(models.quarantined, vault, ledger);
  const planner = new Planner(models.planning, vault, ledger, cortex);
  const playbooks = new PlaybookEngine(kernel, quarantine);

  ledger.append({
    actor: 'kernel', kind: 'intent', labels: LabelSet.EMPTY,
    payload: { op: 'boot', chainVerified: chain.checked, policyVersion: policy.version,
               sinks: firewall.list().length },
  });

  return {
    cortex, warden, firewall, vault, kernel, router, anvil, playbooks, quarantine, planner,
    rootGrant(userId: string): Capability {
      return warden.mintForHuman(userId, [
        { t: 'resource', patterns: ['**'] },
        { t: 'verb', verbs: ['read', 'write', 'append', 'delete', 'execute', 'send', 'grant'] },
        { t: 'expires', atMs: Date.now() + 24 * 3600_000 },
        { t: 'calls', max: 100_000 },
        { t: 'depth', max: 4 },
        { t: 'labels', allowed: ['public:*', 'personal:*', 'confidential:*', 'secret:*'] },
      ]);
    },
    shutdown(): void {
      ledger.anchor((root) => warden.sign(root));
      cortex.close();
    },
  };
}

/** CLI approval broker: deny-by-default when stdin is not a TTY. */
export class ConsoleApprovalBroker implements ApprovalBroker {
  constructor(private readonly autoApprove = false) {}

  async request(req: ApprovalRequest): Promise<ApprovalResponse> {
    const line =
      `[APPROVAL ${req.tier}] risk=${req.risk.toFixed(2)} ` +
      `${req.reversible ? 'reversible' : 'IRREVERSIBLE'} :: ${req.description}`;
    if (this.autoApprove) {
      process.stderr.write(`${line}  -> auto-approved (dev)\n`);
      return { decision: 'granted', by: 'user:dev' };
    }
    if (!process.stdin.isTTY) {
      process.stderr.write(`${line}  -> DENIED (no interactive terminal)\n`);
      return { decision: 'rejected', by: 'kernel', reason: 'no interactive approver available' };
    }
    process.stderr.write(`${line}\n`);
    return { decision: 'rejected', by: 'kernel', reason: 'interactive approval not wired in this build' };
  }
}

export * from './labels.js';
export * from './errors.js';
export * from './ids.js';
export { Cortex } from './memory/cortex.js';
export { Ledger } from './ledger/ledger.js';
export { Capability } from './warden/capability.js';
export { Warden } from './warden/warden.js';
export { PolicyEngine } from './warden/policy.js';
export { EgressFirewall } from './firewall/egress.js';
export { HandleVault } from './handles/vault.js';
export { Kernel, handleRef } from './kernel.js';
export { Saga } from './saga/saga.js';
export { AnvilDemotionEngine } from './anvil/demote.js';
export { PlaybookEngine, loadPlaybook } from './playbook/engine.js';
export { QuarantineZone } from './planner/quarantine.js';
export { Planner } from './planner/planner.js';
export { verifySkillBinary, parseManifest } from './forge/manifest.js';
export { WasmSkillInstance } from './forge/wasm-host.js';

if (import.meta.url === `file://${process.argv[1]}`) {
  const rt = boot(
    { dbPath: '.praxis/praxis.db', policyPath: 'policy/default.policy.json' },
    {
      quarantined: {
        id: 'stub-local',
        async extract() { return { json: {}, confidence: 0, costUsd: 0 }; },
      },
      planning: {
        id: 'stub-local', isLocal: true,
        async complete() { return { text: '{}', costUsd: 0 }; },
      },
    },
    new ConsoleApprovalBroker(),
  );
  process.stderr.write(
    `praxis kernel up  ledger.head=${rt.cortex.ledger.headHash.slice(0, 16)} ` +
      `sinks=${rt.firewall.list().length}\n`,
  );
  process.on('SIGINT', () => { rt.shutdown(); process.exit(0); });
}
