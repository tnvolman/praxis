/**
 * Configuration: schema, load, and hot reload.
 *
 * Two rules make hot reload safe rather than a foot-gun:
 *
 *   1. VALIDATE THEN SWAP. A malformed edit leaves the running config untouched
 *      and surfaces the error. A daemon that reloads into a broken state at 3am
 *      because someone fat-fingered a YAML indent is worse than one that will
 *      not reload at all.
 *
 *   2. WIDENING NEEDS RESTART. Narrowing (removing a host, revoking a channel,
 *      tightening a budget) applies live. WIDENING -- new allowed hosts, new
 *      filesystem roots, higher budgets -- is staged and requires an explicit
 *      apply, because a file write should not silently hand the agent more
 *      authority than it had a second ago.
 */

import { readFileSync, watch, existsSync, statSync, type FSWatcher } from 'node:fs';
import { EventEmitter } from 'node:events';
import { z } from 'zod';
import { parse as parseYaml } from 'yaml';

const Budget = z.object({
  usd: z.number().min(0).default(1),
  toolCalls: z.number().int().min(0).default(100),
  wallMs: z.number().int().min(1000).default(300_000),
});

const BaselineGrant = z.object({
  name: z.string(),
  resources: z.array(z.string()).default([]),
  verbs: z.array(z.enum(['read', 'write', 'append', 'delete', 'execute', 'send', 'grant']))
    .default(['read']),
  labels: z.array(z.string()).default(['public:*']),
  budget: Budget.prefault({}),
  maxDepth: z.number().int().min(0).max(4).default(1),
});

const ChannelConfig = z.object({
  id: z.string().regex(/^[a-z][a-z0-9_-]*$/),
  kind: z.enum(['webchat', 'telegram', 'slack', 'discord', 'whatsapp', 'imessage', 'cli']),
  enabled: z.boolean().default(true),
  /** Secrets are NAMED here and resolved from the OS keychain / env, never inlined. */
  credentialRef: z.string().optional(),
  /** Only these principals may open a main session. Others get isolated sessions. */
  allowedPrincipals: z.array(z.string()).default([]),
  /** Unknown senders: ignore entirely, or answer with a minimal isolated session. */
  unknownSenderPolicy: z.enum(['ignore', 'isolated', 'reject_with_notice']).default('ignore'),
  baseline: z.string().default('chat-default'),
  budget: Budget.prefault({}),
  rateLimit: z.object({
    messagesPerMinute: z.number().int().min(1).default(20),
    burst: z.number().int().min(1).default(5),
  }).prefault({}),
});

const ToolsConfig = z.object({
  fs: z.object({
    enabled: z.boolean().default(false),
    roots: z.array(z.string()).default([]),
    deny: z.array(z.string()).default([]),
    maxFileBytes: z.number().int().default(16 * 1024 * 1024),
    followSymlinks: z.boolean().default(false),
  }).prefault({}),
  http: z.object({
    enabled: z.boolean().default(false),
    allowHosts: z.array(z.string()).default([]),
    maxRedirects: z.number().int().min(0).max(10).default(3),
    maxBytes: z.number().int().default(8 * 1024 * 1024),
    timeoutMs: z.number().int().default(20_000),
  }).prefault({}),
  shell: z.object({
    enabled: z.boolean().default(false),
    /**
     * Exact argv[0] values. There is no shell interpreter anywhere, so these are
     * binaries, not command lines. Suffix an entry with `?` to also permit it
     * through the read-only `shell.inspect` tool, which skips the approval gate.
     */
    allowCommands: z.array(z.string()).default([]),
    timeoutMs: z.number().int().min(100).max(600_000).default(30_000),
    maxOutputBytes: z.number().int().default(1024 * 1024),
    /** Working directory. Jail-checked when tools.fs is enabled. */
    cwd: z.string().optional(),
    /** Explicit environment. The daemon's own environment is NOT inherited. */
    env: z.record(z.string(), z.string()).default({}),
  }).prefault({}),
  browser: z.object({
    enabled: z.boolean().default(false),
    allowHosts: z.array(z.string()).default([]),
    headless: z.boolean().default(true),
  }).prefault({}),
  nodes: z.object({
    notify: z.boolean().default(true),
    screenshot: z.boolean().default(false),
    camera: z.boolean().default(false),
    clipboard: z.boolean().default(false),
  }).prefault({}),
});

const JobConfig = z.object({
  id: z.string(),
  name: z.string(),
  cron: z.string(),
  timezone: z.string().default('UTC'),
  baseline: z.string().default('cron-default'),
  playbook: z.string().optional(),
  prompt: z.string().optional(),
  channelId: z.string().optional(),
  catchUp: z.enum(['skip', 'latest', 'all']).default('latest'),
  overlap: z.enum(['skip', 'queue', 'cancel_previous']).default('skip'),
  jitterMs: z.number().int().min(0).default(0),
  budget: Budget.partial().default({}),
  enabled: z.boolean().default(true),
});

export const PraxisConfigSchema = z.object({
  version: z.literal(1),
  gateway: z.object({
    /** Loopback only. A non-loopback bind is rejected at load, not at runtime. */
    host: z.string().default('127.0.0.1'),
    port: z.number().int().min(1).max(65535).default(7717),
    tokenFile: z.string().default('~/.praxis/gateway.token'),
    /** Extra Origins permitted for the Control UI. */
    allowedOrigins: z.array(z.string()).default([]),
    pairingTtlMs: z.number().int().default(5 * 60_000),
    maxBodyBytes: z.number().int().default(1024 * 1024),
  }).prefault({}),
  storage: z.object({
    dbPath: z.string().default('~/.praxis/praxis.db'),
    trashDir: z.string().default('~/.praxis/trash'),
  }).prefault({}),
  policy: z.object({ file: z.string().default('policy/default.policy.json') }).prefault({}),
  baselines: z.array(BaselineGrant).default([]),
  channels: z.array(ChannelConfig).default([]),
  tools: ToolsConfig.prefault({}),
  jobs: z.array(JobConfig).default([]),
  scheduler: z.object({
    tickMs: z.number().int().min(200).default(1000),
    heartbeatMs: z.number().int().min(1000).default(60_000),
    dailyUsdCap: z.number().min(0).default(5),
  }).prefault({}),
  models: z.object({
    /** ollama | llamacpp | openai | heuristic */
    backend: z.enum(['ollama', 'llamacpp', 'openai', 'heuristic']).default('ollama'),
    baseUrl: z.string().optional(),
    /**
     * Reads untrusted text. Holds no capability. Its job is extraction against
     * a schema. The default matches the planner (gpt-oss:20b) so only one model
     * is loaded; extraction is slower because gpt-oss is a reasoning model.
     */
    quarantine: z.string().default('gpt-oss:20b'),
    /** Holds authority. Never sees untrusted text. */
    planner: z.string().default('gpt-oss:20b'),
    apiKeyRef: z.string().optional(),
    timeoutMs: z.number().int().min(1000).default(120_000),
    maxRetries: z.number().int().min(0).max(5).default(2),
    allowRemote: z.boolean().default(false),
  }).prefault({}),
  agent: z.object({
    /** Tool use requires both this and at least one enabled tool. */
    enableTools: z.boolean().default(true),
    maxPlanSteps: z.number().int().min(1).max(32).default(8),
  }).prefault({}),
});

export type PraxisConfig = z.infer<typeof PraxisConfigSchema>;
export type ChannelConfig = z.infer<typeof ChannelConfig>;
export type JobConfig = z.infer<typeof JobConfig>;
export type BaselineGrant = z.infer<typeof BaselineGrant>;

export class ConfigError extends Error {
  override readonly name = 'ConfigError';
  constructor(message: string, readonly issues: readonly string[] = []) { super(message); }
}

export interface ConfigDiff {
  readonly widened: readonly string[];
  readonly narrowed: readonly string[];
  readonly neutral: readonly string[];
}

/**
 * Classify a config change as widening or narrowing.
 *
 * Widening is anything that lets the agent reach further: more hosts, more
 * filesystem roots, more shell commands, more money, newly enabled tools.
 * Those are staged. Everything else applies immediately.
 */
export function diffConfig(prev: PraxisConfig, next: PraxisConfig): ConfigDiff {
  const widened: string[] = [], narrowed: string[] = [], neutral: string[] = [];

  const setDiff = (label: string, a: readonly string[], b: readonly string[]) => {
    const added = b.filter((x) => !a.includes(x));
    const removed = a.filter((x) => !b.includes(x));
    if (added.length) widened.push(`${label}: +[${added.join(', ')}]`);
    if (removed.length) narrowed.push(`${label}: -[${removed.join(', ')}]`);
  };

  setDiff('tools.fs.roots', prev.tools.fs.roots, next.tools.fs.roots);
  setDiff('tools.http.allowHosts', prev.tools.http.allowHosts, next.tools.http.allowHosts);
  setDiff('tools.shell.allowCommands', prev.tools.shell.allowCommands, next.tools.shell.allowCommands);
  setDiff('tools.browser.allowHosts', prev.tools.browser.allowHosts, next.tools.browser.allowHosts);
  setDiff('gateway.allowedOrigins', prev.gateway.allowedOrigins, next.gateway.allowedOrigins);

  const boolFlip = (label: string, a: boolean, b: boolean) => {
    if (!a && b) widened.push(`${label}: enabled`);
    else if (a && !b) narrowed.push(`${label}: disabled`);
  };
  boolFlip('tools.fs', prev.tools.fs.enabled, next.tools.fs.enabled);
  boolFlip('tools.http', prev.tools.http.enabled, next.tools.http.enabled);
  boolFlip('tools.shell', prev.tools.shell.enabled, next.tools.shell.enabled);
  boolFlip('tools.browser', prev.tools.browser.enabled, next.tools.browser.enabled);
  boolFlip('tools.nodes.screenshot', prev.tools.nodes.screenshot, next.tools.nodes.screenshot);
  boolFlip('tools.nodes.camera', prev.tools.nodes.camera, next.tools.nodes.camera);
  boolFlip('models.allowRemote', prev.models.allowRemote, next.models.allowRemote);
  boolFlip('agent.enableTools', prev.agent.enableTools, next.agent.enableTools);
  if (next.agent.maxPlanSteps > prev.agent.maxPlanSteps) {
    widened.push(`agent.maxPlanSteps: ${prev.agent.maxPlanSteps} -> ${next.agent.maxPlanSteps}`);
  }
  if (prev.models.backend !== next.models.backend) {
    // Switching to a remote backend changes where data can go, so it is a
    // widening even though no allowlist grew.
    (next.models.backend === 'openai' ? widened : neutral)
      .push(`models.backend: ${prev.models.backend} -> ${next.models.backend}`);
  }
  boolFlip('tools.fs.followSymlinks', prev.tools.fs.followSymlinks, next.tools.fs.followSymlinks);

  if (next.scheduler.dailyUsdCap > prev.scheduler.dailyUsdCap) {
    widened.push(`scheduler.dailyUsdCap: ${prev.scheduler.dailyUsdCap} -> ${next.scheduler.dailyUsdCap}`);
  } else if (next.scheduler.dailyUsdCap < prev.scheduler.dailyUsdCap) {
    narrowed.push(`scheduler.dailyUsdCap: ${prev.scheduler.dailyUsdCap} -> ${next.scheduler.dailyUsdCap}`);
  }

  for (const b of next.baselines) {
    const before = prev.baselines.find((x) => x.name === b.name);
    if (!before) { widened.push(`baselines: +${b.name}`); continue; }
    setDiff(`baselines.${b.name}.resources`, before.resources, b.resources);
    setDiff(`baselines.${b.name}.verbs`, before.verbs, b.verbs);
    if (b.budget.usd > before.budget.usd) {
      widened.push(`baselines.${b.name}.budget.usd: ${before.budget.usd} -> ${b.budget.usd}`);
    }
  }

  const prevCh = new Set(prev.channels.filter((c) => c.enabled).map((c) => c.id));
  for (const c of next.channels.filter((x) => x.enabled)) {
    if (!prevCh.has(c.id)) widened.push(`channels: +${c.id}`);
  }
  for (const id of prevCh) {
    if (!next.channels.some((c) => c.id === id && c.enabled)) narrowed.push(`channels: -${id}`);
  }

  const prevJobs = new Set(prev.jobs.map((j) => j.id));
  for (const j of next.jobs) if (!prevJobs.has(j.id)) neutral.push(`jobs: +${j.id}`);

  return { widened, narrowed, neutral };
}

export interface ConfigEvents {
  reloaded: [{ config: PraxisConfig; diff: ConfigDiff }];
  staged: [{ pending: PraxisConfig; diff: ConfigDiff }];
  error: [ConfigError];
}

export class ConfigStore extends EventEmitter<ConfigEvents> {
  private current: PraxisConfig;
  private pending: PraxisConfig | null = null;
  private watcher: FSWatcher | null = null;
  private debounce: NodeJS.Timeout | null = null;
  private lastMtimeMs = 0;

  private constructor(readonly path: string, initial: PraxisConfig) {
    super();
    this.current = initial;
    if (existsSync(path)) this.lastMtimeMs = statSync(path).mtimeMs;
  }

  static load(path: string): ConfigStore {
    return new ConfigStore(path, parseConfigFile(path));
  }

  static fromObject(raw: unknown, path = '<memory>'): ConfigStore {
    return new ConfigStore(path, validate(raw));
  }

  get(): PraxisConfig { return this.current; }
  get staged(): PraxisConfig | null { return this.pending; }

  /**
   * Watch for edits. Debounced, because editors write in several syscalls and a
   * reload triggered on the first one sees a truncated file.
   */
  watch(debounceMs = 250): void {
    if (this.watcher || !existsSync(this.path)) return;
    this.watcher = watch(this.path, () => {
      if (this.debounce) clearTimeout(this.debounce);
      this.debounce = setTimeout(() => this.reload(), debounceMs);
    });
    this.watcher.unref?.();
  }

  unwatch(): void {
    this.watcher?.close();
    this.watcher = null;
    if (this.debounce) clearTimeout(this.debounce);
  }

  /**
   * Re-read and validate. Narrowing applies at once; widening is staged.
   * A parse or validation failure emits `error` and changes nothing.
   */
  reload(): { applied: boolean; diff: ConfigDiff } | null {
    let next: PraxisConfig;
    try {
      next = parseConfigFile(this.path);
    } catch (e) {
      const err = e instanceof ConfigError ? e : new ConfigError(String(e));
      this.emit('error', err);
      return null;
    }

    const diff = diffConfig(this.current, next);

    if (diff.widened.length > 0) {
      this.pending = next;
      this.emit('staged', { pending: next, diff });
      // Narrowing inside the same edit is applied immediately even while the
      // widening waits: a config that both revokes and grants should revoke now.
      if (diff.narrowed.length > 0) {
        this.current = applyNarrowingOnly(this.current, next);
        this.emit('reloaded', { config: this.current, diff: { ...diff, widened: [] } });
      }
      return { applied: false, diff };
    }

    this.current = next;
    this.pending = null;
    this.emit('reloaded', { config: next, diff });
    return { applied: true, diff };
  }

  /** Apply a staged widening. Requires an explicit human action. */
  applyStaged(byHuman: string): { applied: boolean; diff: ConfigDiff | null } {
    if (!this.pending) return { applied: false, diff: null };
    const diff = diffConfig(this.current, this.pending);
    this.current = this.pending;
    this.pending = null;
    this.emit('reloaded', { config: this.current, diff });
    void byHuman;
    return { applied: true, diff };
  }

  discardStaged(): void { this.pending = null; }
}

/**
 * Take the narrowing half of an edit and leave the widening behind.
 * Intersection for allowlists, minimum for budgets.
 */
function applyNarrowingOnly(cur: PraxisConfig, next: PraxisConfig): PraxisConfig {
  const keepIntersection = (a: readonly string[], b: readonly string[]) => a.filter((x) => b.includes(x));
  return {
    ...cur,
    tools: {
      ...cur.tools,
      fs: { ...cur.tools.fs,
            enabled: cur.tools.fs.enabled && next.tools.fs.enabled,
            roots: keepIntersection(cur.tools.fs.roots, next.tools.fs.roots),
            followSymlinks: cur.tools.fs.followSymlinks && next.tools.fs.followSymlinks },
      http: { ...cur.tools.http,
              enabled: cur.tools.http.enabled && next.tools.http.enabled,
              allowHosts: keepIntersection(cur.tools.http.allowHosts, next.tools.http.allowHosts) },
      browser: { ...cur.tools.browser,
                 enabled: cur.tools.browser.enabled && next.tools.browser.enabled,
                 allowHosts: keepIntersection(cur.tools.browser.allowHosts,
                                              next.tools.browser.allowHosts) },
      shell: { ...cur.tools.shell,
               enabled: cur.tools.shell.enabled && next.tools.shell.enabled,
               allowCommands: cur.tools.shell.allowCommands.filter(
                 (x) => next.tools.shell.allowCommands.includes(x)) },
      nodes: { notify: cur.tools.nodes.notify && next.tools.nodes.notify,
               screenshot: cur.tools.nodes.screenshot && next.tools.nodes.screenshot,
               camera: cur.tools.nodes.camera && next.tools.nodes.camera,
               clipboard: cur.tools.nodes.clipboard && next.tools.nodes.clipboard },
    },
    scheduler: { ...cur.scheduler,
                 dailyUsdCap: Math.min(cur.scheduler.dailyUsdCap, next.scheduler.dailyUsdCap) },
    channels: cur.channels.map((c) => {
      const n = next.channels.find((x) => x.id === c.id);
      return n && !n.enabled ? { ...c, enabled: false } : c;
    }),
    models: { ...cur.models, allowRemote: cur.models.allowRemote && next.models.allowRemote },
  };
}

function parseConfigFile(path: string): PraxisConfig {
  if (!existsSync(path)) throw new ConfigError(`no config file at ${path}`);
  const text = readFileSync(path, 'utf8');
  let raw: unknown;
  try {
    raw = path.endsWith('.json') ? JSON.parse(text) : parseYaml(text);
  } catch (e) {
    throw new ConfigError(`config at ${path} is not valid ${path.endsWith('.json') ? 'JSON' : 'YAML'}: ${String(e)}`);
  }
  return validate(raw);
}

function validate(raw: unknown): PraxisConfig {
  const parsed = PraxisConfigSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ConfigError('config failed validation',
      parsed.error.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`));
  }
  const cfg = parsed.data;

  // Refusing a non-loopback bind at LOAD time rather than trusting the operator
  // to notice: exposing this control plane on 0.0.0.0 hands the agent's full
  // authority to the local network.
  const host = cfg.gateway.host;
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) {
    throw new ConfigError(
      `gateway.host must be a loopback address, got '${host}'. ` +
      `The control plane grants full agent authority; put a reverse proxy with its ` +
      `own authentication in front if you need remote access.`);
  }

  const names = new Set(cfg.baselines.map((b) => b.name));
  for (const c of cfg.channels) {
    if (!names.has(c.baseline)) {
      throw new ConfigError(`channel '${c.id}' references unknown baseline '${c.baseline}'`);
    }
  }
  for (const j of cfg.jobs) {
    if (!names.has(j.baseline)) {
      throw new ConfigError(`job '${j.id}' references unknown baseline '${j.baseline}'`);
    }
  }
  const ids = cfg.channels.map((c) => c.id);
  if (new Set(ids).size !== ids.length) throw new ConfigError('duplicate channel ids');

  return cfg;
}
