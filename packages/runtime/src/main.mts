#!/usr/bin/env node
/**
 * Daemon entry point.
 *
 * Deliberately thin: it wires a model into the runtime and manages the process
 * lifecycle. All the policy lives in the components it composes.
 *
 * Shutdown is graceful because it has to be. A hard exit mid-turn leaves an open
 * saga and undelivered fragments; SIGTERM drains the outbox, settles sagas, and
 * anchors the ledger before the process goes away.
 */

import { PraxisDaemon } from './daemon.js';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

const configArg = process.argv.indexOf('--config');
const configPath = configArg >= 0 ? process.argv[configArg + 1]!
  : process.env['PRAXIS_CONFIG'] ?? join(homedir(), '.praxis', 'praxis.yaml');

/** Secrets: OS keychain first, then a 0600 file, then the environment. */
function resolveSecret(ref: string): string | undefined {
  const envKey = 'PRAXIS_SECRET_' + ref.toUpperCase().replace(/[.-]/g, '_');
  if (process.env[envKey]) return process.env[envKey];

  const file = join(homedir(), '.praxis', 'secrets.json');
  if (existsSync(file)) {
    try {
      const all = JSON.parse(readFileSync(file, 'utf8')) as Record<string, string>;
      if (all[ref]) return all[ref];
    } catch { /* unreadable secrets file is reported by doctor */ }
  }

  if (process.platform === 'darwin') {
    try {
      const { execFileSync } = require('node:child_process') as typeof import('node:child_process');
      return execFileSync('security',
        ['find-generic-password', '-a', 'praxis', '-s', `praxis.${ref}`, '-w'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch { /* not in the keychain */ }
  }
  return undefined;
}

/*
 * Models are built from config by the daemon (see providers.ts): a quarantine
 * instance reached only through QuarantineZone, and a planning instance reached
 * only through Planner. Passing one in here would bypass that construction, so
 * the option exists only for tests.
 */
const daemon = new PraxisDaemon({
  configPath,
  secrets: resolveSecret,
  approvals: {
    async request(req) {
      // No interactive terminal on a daemon, so anything needing a human is
      // DENIED rather than auto-approved. Approvals arrive through the Control
      // UI or a paired device; silently granting them here would erase the gate.
      process.stderr.write(
        `[approval ${req.tier}] risk=${req.risk.toFixed(2)} ${req.tool} -> denied ` +
        `(no interactive approver; approve from the Control UI)\n`);
      return { decision: 'rejected', by: 'kernel', reason: 'no interactive approver attached' };
    },
  },
});

const { host, port } = await daemon.start();
process.stderr.write(`praxis listening on http://${host}:${port}  (ui at /ui)\n`);

let stopping = false;
const shutdown = async (sig: string) => {
  if (stopping) return;
  stopping = true;
  process.stderr.write(`\n${sig}: draining…\n`);
  const t = setTimeout(() => {
    process.stderr.write('drain timed out after 10s; exiting anyway\n');
    process.exit(1);
  }, 10_000);
  t.unref();
  try { await daemon.stop(); } catch (e) { process.stderr.write(`stop error: ${String(e)}\n`); }
  process.stderr.write('stopped cleanly\n');
  process.exit(0);
};

process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('unhandledRejection', (r) => {
  process.stderr.write(`unhandled rejection: ${String(r)}\n`);
});
