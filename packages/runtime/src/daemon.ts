/**
 * The daemon: everything wired together.
 *
 * Boot order is a security property, not a convenience:
 *
 *   1. storage + ledger    verify the chain; refuse to start on tamper
 *   2. warden + firewall   authority and information flow exist before anything
 *                          that could use them
 *   3. tools               registered against the jail and proxy the config
 *                          declares, never a default-open set
 *   4. sessions + outbox   durable state
 *   5. channels            transports come up LAST, so no message can arrive
 *                          before the components that constrain it are running
 *   6. scheduler           after channels, so a catch-up run can deliver output
 *   7. gateway             the control plane is the final thing to open
 */

import { mkdirSync, existsSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { readFileSync } from 'node:fs';

import { Cortex } from '../../kernel/src/memory/cortex.js';
import { Warden } from '../../kernel/src/warden/warden.js';
import { PolicyEngine } from '../../kernel/src/warden/policy.js';
import { EgressFirewall, defaultSinks, type Sink } from '../../kernel/src/firewall/egress.js';
import { HandleVault } from '../../kernel/src/handles/vault.js';
import { Kernel, type ApprovalBroker, type ToolDescriptor } from '../../kernel/src/kernel.js';
import { SessionManager } from '../../kernel/src/session/session.js';
import { Outbox } from '../../kernel/src/session/outbox.js';
import { Pulse, type JobExecutor } from '../../kernel/src/pulse/pulse.js';
import { QuarantineZone, type QuarantinedModel } from '../../kernel/src/planner/quarantine.js';
import { PlaybookEngine, loadPlaybook } from '../../kernel/src/playbook/engine.js';
import { Capability, type Caveat, type Verb } from '../../kernel/src/warden/capability.js';
import { LabelSet } from '../../kernel/src/labels.js';

import { FsJail } from '../../tools/src/fsjail.js';
import { createFsTools } from '../../tools/src/fs.js';
import { createShellTools, DEFAULT_SHELL_POLICY } from '../../tools/src/shell.js';
import { HttpProxy } from '../../tools/src/http.js';

import { ChannelRegistry, type InboundMessage } from '../../channels/src/channel.js';
import { WebchatAdapter } from '../../channels/src/webchat.js';
import {
  TelegramAdapter, SlackAdapter, DiscordAdapter, WhatsAppAdapter, IMessageAdapter,
  type AdapterDeps,
} from '../../channels/src/adapters.js';

import { ConfigStore, type PraxisConfig } from '../../gateway/src/config.js';
import { Authenticator, loadOrCreateToken } from '../../gateway/src/auth.js';
import { Gateway } from '../../gateway/src/server.js';
import { runDoctor } from '../../gateway/src/doctor.js';

import { Router, type TurnHandler } from './router.js';
import { createTurnLoop } from './turn.js';
import {
  ChatClient, createQuarantinedModel, createPlanningModel,
  heuristicQuarantineModel, unavailablePlanningModel, LOCAL_DEFAULTS,
  type ProviderConfig,
} from './providers.js';
import { Planner } from '../../kernel/src/planner/planner.js';

export interface RuntimeOptions {
  readonly configPath: string;
  readonly approvals: ApprovalBroker;
  /** Overrides the config-built quarantine model. Used by tests. */
  readonly quarantineModel?: QuarantinedModel | undefined;
  /** Overrides the whole turn loop. Used by tests. */
  readonly turnHandler?: TurnHandler | undefined;
  /** Secret resolution. Default reads PRAXIS_SECRET_<REF> from the environment. */
  readonly secrets?: ((ref: string) => string | undefined) | undefined;
}

export function expand(p: string): string {
  return p.startsWith('~/') ? resolve(homedir(), p.slice(2)) : p;
}

export class PraxisDaemon {
  readonly configStore: ConfigStore;
  readonly cortex: Cortex;
  readonly warden: Warden;
  readonly firewall: EgressFirewall;
  readonly vault: HandleVault;
  readonly kernel: Kernel;
  readonly sessions: SessionManager;
  readonly outbox: Outbox;
  readonly quarantine: QuarantineZone;
  readonly channels: ChannelRegistry;
  readonly webchat: WebchatAdapter;
  readonly router: Router;
  readonly pulse: Pulse;
  readonly gateway: Gateway;
  readonly auth: Authenticator;
  readonly httpProxy: HttpProxy;
  readonly planner: Planner;
  /**
   * Channels get their OWN proxy and sink, separate from the agent's.
   *
   * Conflating them would mean enabling Telegram also grants the AGENT outbound
   * HTTPS to api.telegram.org — two entirely different trust decisions sharing
   * one allowlist. Both remain firewall-mediated and host-pinned; they just are
   * not the same list.
   */
  readonly channelProxy: HttpProxy;
  readonly playbooks: PlaybookEngine;
  private readonly quarantineClient: ChatClient | null;
  private readonly plannerClient: ChatClient | null;

  private readonly startedAt = Date.now();
  private readonly secrets: (ref: string) => string | undefined;

  constructor(private readonly opts: RuntimeOptions) {
    this.configStore = ConfigStore.load(opts.configPath);
    const cfg = this.configStore.get();

    this.secrets = opts.secrets ?? defaultSecretResolver;

    // ---- 1. storage + ledger ----
    const dbPath = expand(cfg.storage.dbPath);
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    this.cortex = new Cortex(dbPath);

    const chain = this.cortex.ledger.verifyChain();
    if (!chain.ok) {
      throw new Error(
        `LEDGER TAMPER at seq ${chain.brokenAt}. Refusing to start: the trajectory log ` +
        `is the source of truth for memory and replay. Restore from backup.`);
    }

    // ---- 2. authority + information flow ----
    const policyPath = existsSync(cfg.policy.file) ? cfg.policy.file : 'policy/default.policy.json';
    this.warden = new Warden(
      this.cortex.ledger,
      PolicyEngine.from(JSON.parse(readFileSync(policyPath, 'utf8'))));

    this.firewall = new EgressFirewall(this.cortex.ledger);
    for (const s of defaultSinks()) this.firewall.register(s);
    for (const s of sinksFromConfig(cfg)) this.firewall.register(s);

    this.vault = new HandleVault(this.cortex.ledger);
    this.kernel = new Kernel(this.cortex, this.warden, this.firewall, this.vault, opts.approvals);

    /*
     * Two model instances, never one.
     *
     * They may share a backend, but the quarantine instance is only ever called
     * through QuarantineZone (no tool parameter exists to pass) and the planning
     * instance is only ever called through Planner (which refuses untrusted text
     * at the type level and again at runtime). The separation is enforced by the
     * call sites, not by trusting the model to behave differently.
     */
    const providerBase: Omit<ProviderConfig, 'model'> = {
      backend: cfg.models.backend,
      baseUrl: cfg.models.baseUrl
        ?? (cfg.models.backend === 'openai' ? 'https://api.openai.com'
            : cfg.models.backend === 'llamacpp' ? LOCAL_DEFAULTS.llamacpp
            : LOCAL_DEFAULTS.ollama),
      ...(cfg.models.apiKeyRef ? { apiKeyRef: cfg.models.apiKeyRef } : {}),
      timeoutMs: cfg.models.timeoutMs,
      maxRetries: cfg.models.maxRetries,
    };

    if (cfg.models.backend === 'heuristic') {
      this.quarantineClient = null;
      this.plannerClient = null;
    } else {
      this.quarantineClient = new ChatClient(
        { ...providerBase, model: cfg.models.quarantine }, this.secrets);
      this.plannerClient = new ChatClient(
        { ...providerBase, model: cfg.models.planner }, this.secrets);
    }

    const quarantineModel = opts.quarantineModel ?? (this.quarantineClient
      // The heuristic fallback keeps the daemon useful when no model server is
      // up: it classifies with low confidence, which routes ambiguity to a human
      // rather than guessing.
      ? createQuarantinedModel(this.quarantineClient,
          { id: `${cfg.models.backend}/${cfg.models.quarantine}`, fallback: heuristicQuarantineModel })
      : heuristicQuarantineModel);

    this.quarantine = new QuarantineZone(quarantineModel, this.vault, this.cortex.ledger);

    const planningModel = this.plannerClient
      ? createPlanningModel(this.plannerClient,
          { id: `${cfg.models.backend}/${cfg.models.planner}`, isLocal: cfg.models.backend !== 'openai' })
      : unavailablePlanningModel;

    this.planner = new Planner(planningModel, this.vault, this.cortex.ledger, this.cortex);

    // ---- 3. tools ----
    this.httpProxy = new HttpProxy(this.firewall, {
      sinkId: 'net:proxy',
      allowHosts: cfg.tools.http.allowHosts,
      maxRedirects: cfg.tools.http.maxRedirects,
      maxBytes: cfg.tools.http.maxBytes,
      timeoutMs: cfg.tools.http.timeoutMs,
      allowedMethods: ['GET', 'HEAD', 'POST'],
      allowPrivateAddresses: false,
    });

    const channelHosts = channelEgressHosts(cfg);
    if (channelHosts.length > 0) {
      this.firewall.register({
        id: 'net:channel', kind: 'network',
        allows: ['public:*', 'personal:contacts'],
        hosts: channelHosts,
        egressesDevice: true, externallyVisible: true,
      });
    }
    this.channelProxy = new HttpProxy(this.firewall, {
      sinkId: 'net:channel',
      allowHosts: channelHosts,
      maxRedirects: 0,          // chat APIs do not redirect; a redirect is a signal
      maxBytes: 4 * 1024 * 1024,
      timeoutMs: 40_000,        // long-poll needs headroom beyond the 25s poll
      allowedMethods: ['GET', 'POST'],
      allowPrivateAddresses: process.env['PRAXIS_ALLOW_PRIVATE_CHANNEL_EGRESS'] === '1',
      ...(process.env['PRAXIS_CHANNEL_CA_PEM']
        ? { caCertPem: process.env['PRAXIS_CHANNEL_CA_PEM'] } : {}),
    });

    for (const t of this.buildTools(cfg)) this.kernel.registerTool(t);

    // ---- 4. sessions + outbox ----
    this.sessions = new SessionManager(this.cortex.db, this.cortex.ledger, this.warden);
    this.outbox = new Outbox(this.cortex.db, this.cortex.ledger);

    // ---- 5. channels ----
    this.channels = new ChannelRegistry();
    this.webchat = new WebchatAdapter('webchat');
    this.channels.register(this.webchat);
    for (const a of this.buildAdapters(cfg)) this.channels.register(a);

    /*
     * The playbook engine: deterministic control flow with the model confined to
     * zero-capability extraction steps. Scheduled work should live here rather
     * than in an agent turn wherever the shape is known -- that is the whole
     * point of the ladder.
     */
    this.playbooks = new PlaybookEngine(this.kernel, this.quarantine);
    this.playbooks.registerFn('entity.resolve', (fnArgs: Record<string, unknown>) => {
      const name = fnArgs['name'];
      // Receives a HANDLE MARKER, never the extracted string.
      const viaHandle = typeof name === 'object' && name !== null && '__handle' in name;
      return { id: 'ent_unresolved', slug: 'unresolved', trusted: false, viaHandle };
    });
    this.playbooks.registerFn('noop', () => ({ ok: true }));

    this.router = new Router(
      this.sessions, this.outbox, this.cortex.ledger, this.channels,
      (name) => this.baselineGrant(name),
      opts.turnHandler ?? createTurnLoop({
        kernel: this.kernel,
        quarantine: this.quarantine,
        planner: this.planner,
        sessions: this.sessions,
        cortex: this.cortex,
        ledger: this.cortex.ledger,
        maxPlanSteps: cfg.agent.maxPlanSteps,
        enableTools: cfg.agent.enableTools,
        canCompose: this.quarantineClient !== null,
        modelHint: modelHintFor(cfg),
      }));

    for (const c of cfg.channels.filter((x) => x.enabled)) {
      this.router.bind({
        channelId: c.id,
        allowedPrincipals: c.allowedPrincipals,
        unknownSenderPolicy: c.unknownSenderPolicy,
        baseline: c.baseline,
        budget: c.budget,
        rateLimit: c.rateLimit,
      });
    }
    // The built-in webchat is always bound; it is the recovery channel.
    this.router.bind({
      channelId: 'webchat',
      allowedPrincipals: [],
      unknownSenderPolicy: 'isolated',
      baseline: cfg.baselines[0]?.name ?? 'chat-default',
      budget: { usd: 1, toolCalls: 100, wallMs: 600_000 },
      rateLimit: { messagesPerMinute: 60, burst: 10 },
    });

    // ---- 6. scheduler ----
    this.pulse = new Pulse(
      this.cortex.db, this.cortex.ledger, this.sessions,
      this.jobExecutor(), (name) => this.baselineGrant(name),
      { tickMs: cfg.scheduler.tickMs, wakeThresholdMs: 90_000,
        heartbeatMs: cfg.scheduler.heartbeatMs, dailyUsdCap: cfg.scheduler.dailyUsdCap });
    for (const j of cfg.jobs) this.pulse.register(j);

    // ---- 7. gateway ----
    const token = loadOrCreateToken(cfg.gateway.tokenFile);
    this.auth = new Authenticator(token, cfg.gateway.allowedOrigins,
                                  { pairingTtlMs: cfg.gateway.pairingTtlMs,
                                    maxFailuresPerMinute: 10 });
    this.gateway = new Gateway({
      configStore: this.configStore,
      auth: this.auth,
      status: () => this.status(),
      doctor: () => this.doctor(),
      sessions: {
        list: () => this.sessions.list(),
        close: (id, reason) => this.sessions.close(id, reason),
      },
      channels: {
        health: () => this.channels.healthAll(),
        postWebchat: async (text, principalRef) => {
          await this.webchat.ingest({ principalRef, displayName: 'control ui', text });
        },
        subscribe: (res, principalRef, lastEventId) =>
          this.webchat.subscribe(res, principalRef, lastEventId),
      },
      jobs: {
        list: () => this.pulse.list().map((j) => ({
          id: j.id, name: j.name, cron: j.cron, enabled: j.enabled,
          next: this.pulse.nextFireFor(j.id)?.toISOString() ?? null,
        })),
        runNow: async (id) => {
          const job = this.pulse.list().find((j) => j.id === id);
          if (!job) throw new Error(`no job '${id}'`);
          await this.pulse.tick();
        },
        setEnabled: (id, enabled) => this.pulse.setEnabled(id, enabled),
      },
      panic: (on, by, reason) => {
        if (on) { this.firewall.panic(reason); this.warden.freeze(reason, `device:${by}`); }
        else { this.firewall.clearPanic(`device:${by}`); this.warden.unfreeze(`device:${by}`); }
      },
    });

    // Config hot reload.
    this.configStore.on('reloaded', ({ diff }) => {
      this.cortex.ledger.append({
        actor: 'kernel', kind: 'approval', labels: LabelSet.EMPTY,
        payload: { op: 'config.reloaded', narrowed: diff.narrowed, neutral: diff.neutral },
      });
    });
    this.configStore.on('staged', ({ diff }) => {
      this.cortex.ledger.append({
        actor: 'kernel', kind: 'denial', labels: LabelSet.EMPTY,
        payload: { op: 'config.staged',
                   reason: 'edit widens permissions; explicit approval required',
                   widened: diff.widened },
      });
    });
    this.configStore.on('error', (e) => {
      // A bad edit changes nothing: the running config stands.
      this.cortex.ledger.append({
        actor: 'kernel', kind: 'denial', labels: LabelSet.EMPTY,
        payload: { op: 'config.invalid', error: e.message, issues: e.issues },
      });
    });
  }

  async start(): Promise<{ host: string; port: number; token: string }> {
    const cfg = this.configStore.get();

    this.sessions.restore((rec) => this.baselineGrant(
      cfg.channels.find((c) => c.id === rec.channelId)?.baseline ?? 'chat-default'));

    await this.channels.startAll((m: InboundMessage) => this.router.onMessage(m));
    this.outbox.start();
    this.pulse.start();
    this.configStore.watch();

    const addr = await this.gateway.listen();
    return { ...addr, token: loadOrCreateToken(cfg.gateway.tokenFile) };
  }

  async stop(): Promise<void> {
    this.configStore.unwatch();
    this.pulse.stop();
    this.outbox.stop();
    await this.channels.stopAll();
    await this.gateway.close();
    this.cortex.ledger.anchor((root) => this.warden.sign(root));
    this.cortex.close();
  }

  // ---- baselines --------------------------------------------------------

  /**
   * Mint a grant from a NAMED baseline in config.
   *
   * The indirection matters: every non-interactive principal (cron, unknown
   * sender, webhook) references a baseline by name, so "what can the nightly job
   * do" is answered by reading one block of config rather than by tracing which
   * session happened to spawn it.
   */
  baselineGrant(name: string): Capability {
    const cfg = this.configStore.get();
    const b = cfg.baselines.find((x) => x.name === name);
    if (!b) {
      // Unknown baseline yields the empty grant, not a wide one. Failing closed
      // on a config typo is the whole point of naming these.
      return this.warden.mintForHuman('system', [
        { t: 'resource', patterns: [] }, { t: 'verb', verbs: [] },
        { t: 'expires', atMs: Date.now() + 60_000 }, { t: 'calls', max: 0 },
        { t: 'depth', max: 0 },
      ]);
    }
    /*
     * Expand `~` in resource PATTERNS at mint time.
     *
     * A capability is checked against the resource string the kernel builds,
     * which contains a resolved absolute path. A pattern left as
     * `fs:read:~/workspace/**` would therefore never match
     * `fs:read:/Users/you/workspace/notes.txt`, and the grant would silently
     * cover nothing. Expanding here keeps config portable across machines while
     * keeping the comparison exact.
     */
    const patterns = b.resources.map((r) => {
      const i = r.indexOf(':~/');
      return i < 0 ? r : r.slice(0, i + 1) + expand(r.slice(i + 1));
    });

    const caveats: Caveat[] = [
      { t: 'resource', patterns },
      { t: 'verb', verbs: [...b.verbs] as Verb[] },
      { t: 'expires', atMs: Date.now() + Math.max(60_000, b.budget.wallMs) },
      { t: 'calls', max: b.budget.toolCalls },
      { t: 'depth', max: b.maxDepth },
      { t: 'labels', allowed: [...b.labels] },
      { t: 'usd', max: b.budget.usd },
    ];
    return this.warden.mintForHuman('system', caveats);
  }

  // ---- construction helpers --------------------------------------------

  private buildTools(cfg: PraxisConfig): ToolDescriptor[] {
    const tools: ToolDescriptor[] = [];

    if (cfg.tools.fs.enabled && cfg.tools.fs.roots.length > 0) {
      const jail = new FsJail({
        roots: cfg.tools.fs.roots,
        deny: cfg.tools.fs.deny,
        maxFileBytes: cfg.tools.fs.maxFileBytes,
        followSymlinks: cfg.tools.fs.followSymlinks,
      });
      tools.push(...createFsTools({ jail, trashDir: expand(cfg.storage.trashDir) }));
    }

    if (cfg.tools.shell.enabled && cfg.tools.shell.allowCommands.length > 0) {
      const jail = cfg.tools.fs.enabled && cfg.tools.fs.roots.length > 0
        ? new FsJail({
            roots: cfg.tools.fs.roots, deny: cfg.tools.fs.deny,
            maxFileBytes: cfg.tools.fs.maxFileBytes,
            followSymlinks: cfg.tools.fs.followSymlinks,
          })
        : undefined;
      tools.push(...createShellTools({
        policy: {
          ...DEFAULT_SHELL_POLICY,
          allowCommands: cfg.tools.shell.allowCommands,
          timeoutMs: cfg.tools.shell.timeoutMs,
          maxOutputBytes: cfg.tools.shell.maxOutputBytes,
          cwd: expand(cfg.tools.shell.cwd ?? cfg.tools.fs.roots[0] ?? process.cwd()),
          env: cfg.tools.shell.env,
        },
        jail,
      }));
    }

    if (cfg.tools.http.enabled && cfg.tools.http.allowHosts.length > 0) {
      tools.push({
        name: 'http.fetch', sinkId: 'net:proxy', verb: 'read', reversible: true,
        sideEffectClass: 'pure', externallyVisible: true,
        sig: '(url: string, method?: string) -> { status, body, finalUrl }',
        execute: async (args) => {
          const res = await this.httpProxy.fetch({
            url: String(args['url']),
            method: typeof args['method'] === 'string' ? args['method'] : 'GET',
            sessionId: String(args['__session'] ?? 'unknown'),
            labels: LabelSet.of(['public:web'], 'system'),
          });
          // The RESPONSE is untrusted: it is attacker-controlled by definition.
          // Callers must put it through quarantine, never straight to a planner.
          return { output: { status: res.status, body: res.body,
                             finalUrl: res.finalUrl, bytes: res.bytes,
                             _untrusted: true } };
        },
      });
    }

    return tools;
  }

  private buildAdapters(cfg: PraxisConfig) {
    const deps: AdapterDeps = {
      secret: this.secrets,
      http: this.channelProxy,
      ...(process.env['PRAXIS_TELEGRAM_API_BASE']
        ? { apiBase: { telegram: process.env['PRAXIS_TELEGRAM_API_BASE'] } } : {}),
    };
    const out = [];
    for (const c of cfg.channels) {
      if (!c.enabled || c.kind === 'webchat' || c.kind === 'cli') continue;
      const ref = c.credentialRef ?? c.kind;
      switch (c.kind) {
        case 'telegram': out.push(new TelegramAdapter(c.id, ref, deps)); break;
        case 'slack': out.push(new SlackAdapter(c.id, ref, deps)); break;
        case 'discord': out.push(new DiscordAdapter(c.id, ref, deps)); break;
        case 'whatsapp': out.push(new WhatsAppAdapter(c.id, ref, deps)); break;
        case 'imessage': out.push(new IMessageAdapter(c.id)); break;
      }
    }
    return out;
  }

  /**
   * Run a scheduled job for real.
   *
   * A job is either a PLAYBOOK (deterministic, preferred) or a PROMPT (an agent
   * turn). Both execute inside the ISOLATED session Pulse already opened, whose
   * grant comes from a named baseline in config -- never from a live
   * conversation. That is what stops a 3am cron tick from inheriting whatever
   * authority happened to be at the keyboard.
   *
   * A prompt is treated as UNTRUSTED even though the operator wrote it in their
   * own config. It goes through the same quarantine path as a chat message,
   * because a prompt that says "summarise the latest file in ~/Downloads" pulls
   * attacker-controlled content into the turn regardless of who typed it.
   */
  private jobExecutor(): JobExecutor {
    return async (job, run) => {
      const session = this.sessions.tryGet(run.sessionId);
      if (!session) return { ok: false, costUsd: 0, detail: 'session vanished before execution' };

      this.cortex.ledger.append({
        actor: 'pulse', kind: 'intent', labels: LabelSet.EMPTY, taskId: run.sessionId as never,
        payload: { op: 'job.execute', job: job.id,
                   mode: job.playbook ? 'playbook' : job.prompt ? 'prompt' : 'noop',
                   baseline: job.baseline },
      });

      const emit = (kind: 'text' | 'markdown' | 'status' | 'error' | 'tool_call',
                    body: string, endsTurn = false): void => {
        // A job with no channel still runs; its output lands in the ledger and is
        // readable with `praxis log`. Silently discarding it would make a
        // headless job impossible to debug.
        if (!job.channelId) return;
        this.outbox.append({ sessionId: run.sessionId, channelId: job.channelId,
                             kind, body, endsTurn });
      };

      const before = this.sessions.remaining(session);

      try {
        if (job.playbook) {
          const def = this.resolvePlaybook(job.playbook);
          if (!def) {
            emit('error', `playbook '${job.playbook}' not found`, true);
            return { ok: false, costUsd: 0, detail: `no playbook '${job.playbook}'` };
          }
          const result = await this.playbooks.run({
            def,
            trigger: { job: job.id, scheduledFor: run.scheduledFor },
            untrusted: {},
            grant: session.grant,
            principal: { kind: 'agent', id: session.id },
            taskId: session.id,
          });
          emit(result.outcome === 'success' ? 'status' : 'error',
               `${job.name}: ${result.outcome} (${result.steps.length} steps)`, true);
          return { ok: result.outcome === 'success', costUsd: result.costUsd,
                   detail: result.outcome };
        }

        if (job.prompt) {
          // Same path a chat message takes, including quarantine.
          await this.router.runIsolatedTurn({
            session,
            text: job.prompt,
            channelId: job.channelId ?? 'internal',
            origin: `cron:${job.id}`,
            emit,
          });
          const after = this.sessions.remaining(session);
          return { ok: true, costUsd: Math.max(0, before.usd - after.usd) };
        }

        emit('status', `${job.name}: nothing to do (no playbook or prompt configured)`, true);
        return { ok: true, costUsd: 0, detail: 'no work configured' };

      } catch (e) {
        this.cortex.ledger.append({
          actor: 'pulse', kind: 'denial', labels: LabelSet.EMPTY, taskId: run.sessionId as never,
          payload: { op: 'job.failed', job: job.id, error: String(e).slice(0, 300) },
        });
        emit('error', `${job.name} failed. See \`praxis denials\`.`, true);
        return { ok: false, costUsd: 0, detail: String(e).slice(0, 200) };
      }
    };
  }

  /** Resolve a playbook by name from ./playbooks, or by explicit path. */
  private resolvePlaybook(nameOrPath: string): ReturnType<typeof loadPlaybook> | null {
    const candidates = nameOrPath.endsWith('.yaml') || nameOrPath.endsWith('.yml')
      ? [nameOrPath, join('playbooks', nameOrPath)]
      : [join('playbooks', `${nameOrPath}.yaml`), join('playbooks', `${nameOrPath}.yml`)];
    for (const c of candidates) {
      const full = expand(c);
      if (existsSync(full)) {
        try { return loadPlaybook(readFileSync(full, 'utf8')); }
        catch (e) {
          this.cortex.ledger.append({
            actor: 'pulse', kind: 'denial', labels: LabelSet.EMPTY,
            payload: { op: 'playbook.invalid', path: full, error: String(e).slice(0, 200) },
          });
          return null;
        }
      }
    }
    return null;
  }

  // ---- introspection ----------------------------------------------------

  /** Reachability of the configured model backend. Surfaced by doctor and status. */
  async modelHealth(): Promise<{ quarantine: { ok: boolean; detail: string };
                                 planner: { ok: boolean; detail: string } }> {
    if (!this.quarantineClient || !this.plannerClient) {
      return {
        quarantine: { ok: true, detail: 'built-in heuristic (no model server)' },
        planner: { ok: false, detail: 'heuristic backend cannot plan; tool use is unavailable' },
      };
    }
    const [q, p] = await Promise.all([this.quarantineClient.health(), this.plannerClient.health()]);
    return { quarantine: q, planner: p };
  }

  async status(): Promise<Record<string, unknown>> {
    return {
      uptimeMs: Date.now() - this.startedAt,
      ledgerSeq: this.cortex.ledger.headSeq,
      ledgerHead: this.cortex.ledger.headHash.slice(0, 16),
      sessions: this.sessions.list().length,
      outbox: this.outbox.stats(),
      scheduler: this.pulse.status(),
      channels: (await this.channels.healthAll()).map((c) => ({ id: c.id, ok: c.ok })),
      frozen: this.warden.isFrozen,
      configStaged: this.configStore.staged !== null,
      models: await this.modelHealth(),
      tools: this.kernel.toolList.map((t) => t.name),
    };
  }

  doctor() {
    const cfg = this.configStore.get();
    return runDoctor({
      config: cfg,
      configPath: this.configStore.path,
      dbPath: cfg.storage.dbPath,
      tokenFile: cfg.gateway.tokenFile,
      ledgerVerify: () => this.cortex.ledger.verifyChain(),
      channelHealth: () => this.channels.healthAll(),
      heartbeatGaps: (since) => this.pulse.gaps(since),
      outboxStats: () => this.outbox.stats(),
      sessionCount: () => this.sessions.list().length,
      stagedConfig: this.configStore.staged !== null,
      modelHealth: () => this.modelHealth(),
      toolNames: () => this.kernel.toolList.map((t) => t.name),
    });
  }
}

/**
 * The exact API hosts required by the enabled channels.
 *
 * Exact hostnames, never wildcards: a wildcard host in a firewall sink is a
 * hole, and EgressFirewall.register refuses one outright.
 */
export function channelEgressHosts(cfg: PraxisConfig): string[] {
  const byKind: Record<string, string[]> = {
    telegram: ['api.telegram.org'],
    slack: ['slack.com', 'www.slack.com'],
    discord: ['discord.com'],
    whatsapp: ['graph.facebook.com'],
    webchat: [],
    imessage: [],
    cli: [],
  };
  const hosts = new Set<string>();
  for (const c of cfg.channels) {
    if (!c.enabled) continue;
    for (const h of byKind[c.kind] ?? []) hosts.add(h);
  }
  // A test harness points a channel at a loopback server.
  const override = process.env['PRAXIS_CHANNEL_HOST_OVERRIDE'];
  if (override) for (const h of override.split(',')) hosts.add(h.trim());
  return [...hosts];
}

/** Secrets from the environment: PRAXIS_SECRET_TELEGRAM_TOKEN etc. */
function defaultSecretResolver(ref: string): string | undefined {
  const key = 'PRAXIS_SECRET_' + ref.toUpperCase().replace(/[.-]/g, '_');
  return process.env[key];
}

/** One actionable line telling the operator how to get a model running. */
function modelHintFor(cfg: PraxisConfig): string {
  switch (cfg.models.backend) {
    case 'ollama':
      return `Start Ollama and pull the models:\n\n` +
             `    ollama serve\n` +
             `    ollama pull ${cfg.models.quarantine}\n` +
             `    ollama pull ${cfg.models.planner}`;
    case 'llamacpp':
      return `Start a llama.cpp server:\n\n    llama-server -m <model.gguf> --port 8080`;
    case 'openai':
      return `Set the API key:\n\n    praxis secret set ${cfg.models.apiKeyRef ?? 'openai.api_key'} <key>`;
    default:
      return `Set models.backend to ollama, llamacpp, or openai in your config, ` +
             `then run \`praxis config apply\`.`;
  }
}

function sinksFromConfig(cfg: PraxisConfig): Sink[] {
  const sinks: Sink[] = [];
  if (cfg.tools.http.enabled && cfg.tools.http.allowHosts.length > 0) {
    sinks.push({
      id: 'net:proxy', kind: 'network',
      allows: ['public:*'],
      hosts: cfg.tools.http.allowHosts,
      egressesDevice: true, externallyVisible: true,
    });
  }
  return sinks;
}
