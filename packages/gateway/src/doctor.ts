/**
 * Diagnostics.
 *
 * Every check answers "what is wrong and what do I type to fix it". A diagnostic
 * that reports `status: degraded` with no remedy has moved the problem from the
 * software to the person, which is not an improvement.
 */

import { existsSync, statSync, accessSync, constants } from 'node:fs';
import { platform, homedir, totalmem, freemem } from 'node:os';
import { resolve } from 'node:path';
import type { DoctorCheck, DoctorReport } from './server.js';
import type { PraxisConfig } from './config.js';

export interface DoctorInputs {
  readonly config: PraxisConfig;
  readonly configPath: string;
  readonly dbPath: string;
  readonly tokenFile: string;
  readonly ledgerVerify: () => { ok: boolean; checked?: number; brokenAt?: number };
  readonly channelHealth: () => Promise<Array<{ id: string; kind: string; ok: boolean; detail: string }>>;
  readonly heartbeatGaps: (sinceMs: number) => Array<{ from: number; to: number; ms: number }>;
  readonly outboxStats: () => { pending: number; inflight: number; delivered: number; dropped: number };
  readonly sessionCount: () => number;
  readonly stagedConfig: boolean;
  readonly modelHealth: () => Promise<{
    quarantine: { ok: boolean; detail: string };
    planner: { ok: boolean; detail: string };
  }>;
  readonly toolNames: () => readonly string[];
}

export async function runDoctor(inp: DoctorInputs): Promise<DoctorReport> {
  const checks: DoctorCheck[] = [];
  const add = (c: DoctorCheck) => checks.push(c);

  // ---- runtime ----------------------------------------------------------
  const major = Number(process.versions.node.split('.')[0]);
  add(major >= 22
    ? { name: 'node', status: 'ok', detail: `v${process.versions.node} on ${platform()}` }
    : { name: 'node', status: 'fail', detail: `v${process.versions.node} is too old`,
        remedy: 'Praxis needs Node 22+. Install it with nvm: `nvm install 22 && nvm use 22`' });

  const freePct = Math.round((freemem() / totalmem()) * 100);
  add(freePct > 10
    ? { name: 'memory', status: 'ok', detail: `${freePct}% free` }
    : { name: 'memory', status: 'warn', detail: `only ${freePct}% free`,
        remedy: 'Local model inference needs headroom; close other applications ' +
                'or switch models.quarantine to a smaller model.' });

  // ---- config and secrets ----------------------------------------------
  add(existsSync(inp.configPath)
    ? { name: 'config', status: 'ok', detail: inp.configPath }
    : { name: 'config', status: 'fail', detail: `missing at ${inp.configPath}`,
        remedy: 'Run `praxis init` to write a starter config.' });

  if (inp.stagedConfig) {
    add({ name: 'config.staged', status: 'warn',
          detail: 'a config edit widens permissions and is waiting for approval',
          remedy: 'Review with `praxis config diff`, then `praxis config apply`.' });
  }

  const tokenPath = expand(inp.tokenFile);
  if (!existsSync(tokenPath)) {
    add({ name: 'gateway.token', status: 'fail', detail: `no token at ${tokenPath}`,
          remedy: 'Start the daemon once with `praxis start`; it creates the token on boot.' });
  } else if (platform() !== 'win32' && (statSync(tokenPath).mode & 0o077) !== 0) {
    add({ name: 'gateway.token', status: 'fail',
          detail: `${tokenPath} is readable by other users`,
          remedy: `chmod 600 ${tokenPath}` });
  } else {
    add({ name: 'gateway.token', status: 'ok', detail: 'present, mode 600' });
  }

  // ---- storage ----------------------------------------------------------
  const db = expand(inp.dbPath);
  try {
    if (existsSync(db)) {
      accessSync(db, constants.R_OK | constants.W_OK);
      add({ name: 'storage', status: 'ok', detail: `${db} (${bytes(statSync(db).size)})` });
    } else {
      add({ name: 'storage', status: 'warn', detail: `${db} does not exist yet`,
            remedy: 'It is created on first start; nothing to do unless start fails.' });
    }
  } catch {
    add({ name: 'storage', status: 'fail', detail: `${db} is not writable`,
          remedy: `Fix ownership: chown $(whoami) ${db}` });
  }

  const chain = inp.ledgerVerify();
  add(chain.ok
    ? { name: 'ledger', status: 'ok', detail: `hash chain intact over ${chain.checked ?? 0} events` }
    : { name: 'ledger', status: 'fail',
        detail: `TAMPER DETECTED: chain diverges at seq ${chain.brokenAt}`,
        remedy: 'The trajectory log is the source of truth for memory and replay. ' +
                'Do not continue on this database. Restore from a backup taken before ' +
                `seq ${chain.brokenAt}, and treat the host as compromised.` });

  // ---- security posture -------------------------------------------------
  const g = inp.config.gateway;
  add(['127.0.0.1', '::1', 'localhost'].includes(g.host)
    ? { name: 'gateway.bind', status: 'ok', detail: `${g.host}:${g.port} (loopback)` }
    : { name: 'gateway.bind', status: 'fail', detail: `bound to ${g.host}`,
        remedy: 'Set gateway.host to 127.0.0.1. The control plane grants full agent authority.' });

  const t = inp.config.tools;
  if (t.fs.enabled && t.fs.roots.length === 0) {
    add({ name: 'tools.fs', status: 'warn', detail: 'enabled but no roots granted',
          remedy: 'Add tools.fs.roots, e.g. ["~/praxis-workspace"]. With no roots every read fails.' });
  } else if (t.fs.enabled) {
    const risky = t.fs.roots.filter((r) => ['/', '~', homedir(), '/etc', '/usr'].includes(expand(r)));
    add(risky.length
      ? { name: 'tools.fs', status: 'fail', detail: `overly broad roots: ${risky.join(', ')}`,
          remedy: 'Grant a specific working directory instead of a home or system root. ' +
                  'A jail that contains everything is not a jail.' }
      : { name: 'tools.fs', status: 'ok', detail: `${t.fs.roots.length} root(s)` });
  }

  if (t.fs.followSymlinks) {
    add({ name: 'tools.fs.symlinks', status: 'warn', detail: 'symlink following is enabled',
          remedy: 'Set tools.fs.followSymlinks to false unless a workflow needs it; ' +
                  'symlinks are the usual way out of a path jail.' });
  }

  if (t.http.enabled && t.http.allowHosts.length === 0) {
    add({ name: 'tools.http', status: 'warn', detail: 'enabled with an empty host allowlist',
          remedy: 'Add tools.http.allowHosts. Every fetch is denied until you do.' });
  } else if (t.http.enabled) {
    add({ name: 'tools.http', status: 'ok', detail: `${t.http.allowHosts.length} host(s) allowed` });
  }

  if (t.shell.enabled) {
    add(t.shell.allowCommands.length === 0
      ? { name: 'tools.shell', status: 'warn', detail: 'enabled with no allowed commands',
          remedy: 'Add tools.shell.allowCommands, or disable it.' }
      : { name: 'tools.shell', status: 'warn',
          detail: `${t.shell.allowCommands.length} command(s): ${t.shell.allowCommands.join(', ')}`,
          remedy: 'Shell execution is the widest tool available. Confirm each entry is ' +
                  'something you want reachable from a chat message.' });
  }

  if (inp.config.models.allowRemote) {
    add({ name: 'models.remote', status: 'warn', detail: 'remote model routing is enabled',
          remedy: 'personal:* data may leave the device. secret:* never does. ' +
                  'Set models.allowRemote to false for fully local operation.' });
  }

  // ---- models -----------------------------------------------------------
  const models = await inp.modelHealth();
  add(models.quarantine.ok
    ? { name: 'model.quarantine', status: 'ok', detail: models.quarantine.detail }
    : { name: 'model.quarantine', status: 'fail', detail: models.quarantine.detail,
        remedy: remedyForModel(inp.config.models.backend, inp.config.models.quarantine) });

  add(models.planner.ok
    ? { name: 'model.planner', status: 'ok', detail: models.planner.detail }
    : { name: 'model.planner', status: 'warn', detail: models.planner.detail,
        remedy: 'Without a planning model the agent can still answer, but cannot use ' +
                'tools. ' + remedyForModel(inp.config.models.backend, inp.config.models.planner) });

  if (inp.config.models.quarantine === inp.config.models.planner &&
      inp.config.models.backend !== 'heuristic') {
    add({ name: 'model.separation', status: 'warn',
          detail: 'the same model serves quarantine and planning',
          remedy: 'This is safe — they are separate instances with separate call sites, ' +
                  'and the quarantine path has no tool parameter to pass. But a smaller, ' +
                  'faster model for models.quarantine will cut latency on every message.' });
  }

  // ---- tools ------------------------------------------------------------
  const tools = inp.toolNames();
  add(tools.length > 0
    ? { name: 'tools', status: 'ok', detail: tools.join(', ') }
    : { name: 'tools', status: 'warn', detail: 'no tools registered',
        remedy: 'The agent can answer but not act. Enable tools.fs, tools.http, ' +
                'or tools.shell in your config, then `praxis config apply`.' });

  if (tools.includes('shell.exec')) {
    const all = inp.config.tools.shell.allowCommands;
    const readOnly = all.filter((c) => c.endsWith('?')).map((c) => c.slice(0, -1));
    const executable = all.filter((c) => !c.endsWith('?'));
    add({ name: 'tools.shell.exec', status: executable.length ? 'warn' : 'ok',
          detail: executable.length
            ? `executable: [${executable.join(', ')}]` +
              (readOnly.length ? `; read-only: [${readOnly.join(', ')}]` : '')
            : `read-only only: [${readOnly.join(', ')}]`,
          ...(executable.length ? { remedy:
            'Every shell.exec call is irreversible and therefore requires approval ' +
            'through the Control UI. Commands run via argv with no shell interpreter, ' +
            'so metacharacters in arguments are inert, and world_untrusted input can ' +
            'never reach a subprocess at all. Confirm each executable entry is one you ' +
            'want reachable from a chat message; add a "?" suffix to make it read-only.' } : {}) });
  }

  // ---- channels ---------------------------------------------------------
  const channels = await inp.channelHealth();
  for (const c of channels) {
    add(c.ok
      ? { name: `channel.${c.id}`, status: 'ok', detail: c.detail }
      : { name: `channel.${c.id}`, status: 'warn', detail: c.detail,
          remedy: remedyForChannel(c.kind) });
  }
  if (channels.length === 0) {
    add({ name: 'channels', status: 'warn', detail: 'no channels configured',
          remedy: 'The built-in webchat is always available at /ui. ' +
                  'Add others with `praxis channel add telegram`.' });
  }

  // ---- liveness ---------------------------------------------------------
  const gaps = inp.heartbeatGaps(Date.now() - 24 * 3600_000);
  add(gaps.length === 0
    ? { name: 'scheduler', status: 'ok', detail: 'no heartbeat gaps in the last 24h' }
    : { name: 'scheduler', status: 'warn',
        detail: `${gaps.length} gap(s); longest ${Math.round(
          Math.max(...gaps.map((x) => x.ms)) / 60_000)} min`,
        remedy: 'The daemon was not running then. Scheduled jobs applied their catch-up ' +
                'policy. To start at login, install packaging/praxis.service (systemd) or ' +
                'packaging/com.praxis.daemon.plist (launchd).' });

  const ob = inp.outboxStats();
  if (ob.dropped > 0) {
    add({ name: 'outbox', status: 'warn', detail: `${ob.dropped} fragment(s) permanently undelivered`,
          remedy: 'Inspect with `praxis log --kind denial`. Usually an expired channel credential.' });
  } else if (ob.pending > 100) {
    add({ name: 'outbox', status: 'warn', detail: `${ob.pending} fragments queued`,
          remedy: 'A channel is not draining. Check `praxis channels`.' });
  } else {
    add({ name: 'outbox', status: 'ok', detail: `${ob.pending} queued, ${ob.delivered} delivered` });
  }

  add({ name: 'sessions', status: 'ok', detail: `${inp.sessionCount()} live` });

  return {
    ok: !checks.some((c) => c.status === 'fail'),
    checks,
    generatedAt: Date.now(),
  };
}

function remedyForModel(backend: string, model: string): string {
  switch (backend) {
    case 'ollama':
      return `Start Ollama and pull the model: \`ollama serve\` then \`ollama pull ${model}\``;
    case 'llamacpp':
      return `Start llama.cpp with an OpenAI-compatible server: ` +
             `\`llama-server -m <model.gguf> --port 8080\``;
    case 'openai':
      return `Set the API key: \`praxis secret set openai.api_key <key>\` and confirm ` +
             `models.apiKeyRef points at it.`;
    default:
      return 'Set models.backend to ollama, llamacpp, or openai in your config.';
  }
}

function remedyForChannel(kind: string): string {
  switch (kind) {
    case 'telegram':
      return 'Create a bot with @BotFather, then store the token: ' +
             '`praxis secret set telegram.token <token>`';
    case 'slack':
      return 'Install the app to your workspace, then set both: ' +
             '`praxis secret set slack.bot_token xoxb-...` and `slack.signing_secret`';
    case 'discord':
      return 'From the Developer Portal, set `discord.bot_token` and `discord.public_key`.';
    case 'whatsapp':
      return 'From Meta Business, set whatsapp.access_token, .phone_number_id, ' +
             '.app_secret and .verify_token. Without app_secret, inbound webhooks ' +
             'cannot be verified and are refused.';
    case 'imessage':
      return 'macOS only. Grant Full Disk Access to the daemon binary in ' +
             'System Settings > Privacy & Security.';
    default:
      return 'Check the channel credentials with `praxis channels`.';
  }
}

function expand(p: string): string {
  return p.startsWith('~/') ? resolve(homedir(), p.slice(2)) : p;
}

function bytes(n: number): string {
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i === 0 ? 0 : 1)}${u[i]}`;
}

/** Render a report for a terminal. */
export function formatDoctor(r: DoctorReport): string {
  const icon = { ok: '\u2713', warn: '!', fail: '\u2717' };
  const color = { ok: '\x1b[32m', warn: '\x1b[33m', fail: '\x1b[31m' };
  const lines: string[] = [];
  for (const c of r.checks) {
    lines.push(`  ${color[c.status]}${icon[c.status]}\x1b[0m ${c.name.padEnd(22)} ${c.detail}`);
    if (c.remedy) {
      for (const l of wrap(c.remedy, 76)) lines.push(`      \x1b[2m${l}\x1b[0m`);
    }
  }
  const fails = r.checks.filter((c) => c.status === 'fail').length;
  const warns = r.checks.filter((c) => c.status === 'warn').length;
  lines.push('', `  ${r.ok ? '\x1b[32mhealthy\x1b[0m' : '\x1b[31munhealthy\x1b[0m'}` +
                 ` — ${r.checks.length} checks, ${fails} failed, ${warns} warnings`);
  return lines.join('\n');
}

function wrap(s: string, width: number): string[] {
  const words = s.split(/\s+/);
  const out: string[] = [];
  let line = '';
  for (const w of words) {
    if ((line + ' ' + w).trim().length > width) { out.push(line.trim()); line = w; }
    else line += ' ' + w;
  }
  if (line.trim()) out.push(line.trim());
  return out;
}
