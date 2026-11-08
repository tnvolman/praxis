#!/usr/bin/env node
/**
 * praxis -- operator CLI.
 *
 * Two design rules:
 *
 *   1. Every command either READS state or is an explicit administrative act.
 *      There is no `praxis run "<arbitrary task>"` executing with the operator's
 *      full authority from a shell where a typo is irreversible.
 *
 *   2. Anything that widens what the agent can reach prints exactly what is
 *      changing and asks first. Permission grants never happen as a side effect
 *      of a convenience command.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync, readdirSync, openSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { homedir, platform } from 'node:os';
import { createInterface } from 'node:readline/promises';
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const HOME = homedir();
const DEFAULT_CONFIG = process.env.PRAXIS_CONFIG ?? join(HOME, '.praxis', 'praxis.yaml');
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const C = {
  dim: s => `\x1b[2m${s}\x1b[0m`, bold: s => `\x1b[1m${s}\x1b[0m`,
  ok: s => `\x1b[32m${s}\x1b[0m`, warn: s => `\x1b[33m${s}\x1b[0m`,
  fail: s => `\x1b[31m${s}\x1b[0m`, accent: s => `\x1b[36m${s}\x1b[0m`,
};

const USAGE = `${C.bold('praxis')} - local-first capability-secured agent runtime

${C.bold('Getting started')}
  praxis init                      interactive setup
  praxis start [--foreground]      start the daemon
  praxis stop                      stop the daemon
  praxis doctor                    diagnose problems, with the fix for each
  praxis ui                        open the Control UI

${C.bold('Talking to it')}
  praxis chat [message]            one-shot, or interactive without args
  praxis tui                       full terminal interface

${C.bold('Inspecting')}
  praxis status                    kernel, channels, sessions, scheduler
  praxis sessions                  live sessions and budgets
  praxis log [--kind K] [-n N]     tail the trajectory ledger
  praxis denials [-n N]            what was refused, and why
  praxis verify [--from SEQ]       recompute the ledger hash chain
  praxis rungs                     the agent -> playbook -> tool ladder
  praxis candidates                Anvil demotion candidates

${C.bold('Configuration')}
  praxis config show|diff|apply
  praxis secret set <ref> [value]  store a credential
  praxis secret list               which credentials exist, never their values

${C.bold('Channels and jobs')}
  praxis channels                  adapter health
  praxis models                    model backend reachability
  praxis channel add <kind>        guided setup
  praxis jobs                      scheduled jobs and next fire times
  praxis job run|enable|disable <id>

${C.bold('Skills')}
  praxis skill new <name>          scaffold a Rust WASM skill
  praxis skill build <path>        compile to wasm32-unknown-unknown
  praxis skill verify <path>       static import check against the manifest
  praxis skill install <path>      verify, show permissions, then install

${C.bold('Devices')}
  praxis pair                      mint a pairing code
  praxis devices                   paired devices
  praxis revoke <deviceId>

${C.bold('Emergency')}
  praxis panic [reason]            freeze every effector immediately
  praxis resume                    unfreeze

${C.dim(`config: ${DEFAULT_CONFIG}`)}
`;

const argv = process.argv.slice(2);
const cmd = argv[0];
const sub = argv[1];

const flag = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i+1] && !argv[i+1].startsWith('-') ? argv[i+1] : d; };
const has = n => argv.includes(n);
const die = (m, c = 1) => { process.stderr.write(`${C.fail('praxis:')} ${m}\n`); process.exit(c); };
const expand = p => p.startsWith('~/') ? resolve(HOME, p.slice(2)) : p;

function loadConfig() {
  const path = flag('--config', DEFAULT_CONFIG);
  if (!existsSync(path)) die(`no config at ${path}\n       run ${C.accent('praxis init')} to create one`);
  return { path, cfg: require('yaml').parse(readFileSync(path, 'utf8')) };
}

function tokenFor(cfg) {
  const p = expand(cfg?.gateway?.tokenFile ?? '~/.praxis/gateway.token');
  if (!existsSync(p)) die(`no gateway token at ${p}\n       is the daemon running? ${C.accent('praxis start')}`);
  return readFileSync(p, 'utf8').trim();
}

async function api(path, opts = {}) {
  const { cfg } = loadConfig();
  const host = cfg?.gateway?.host ?? '127.0.0.1';
  const port = cfg?.gateway?.port ?? 7717;
  let res;
  try {
    res = await fetch(`http://${host}:${port}${path}`, {
      method: opts.method ?? 'GET',
      headers: { authorization: `Bearer ${tokenFor(cfg)}`, ...(opts.body ? { 'content-type': 'application/json' } : {}) },
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
  } catch { die(`cannot reach the daemon at ${host}:${port}\n       start it with ${C.accent('praxis start')}`); }
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = { raw: text }; }
  if (!res.ok) die(`${json.error ?? res.status}${json.code ? ` (${json.code})` : ''}`);
  return json;
}

function table(rows, cols) {
  if (!rows.length) { console.log(C.dim('  (none)')); return; }
  const strip = s => String(s ?? '').replace(/\x1b\[[0-9;]*m/g, '');
  const w = cols.map(c => Math.max(c.length, ...rows.map(r => strip(r[c]).length)));
  console.log('  ' + C.dim(cols.map((c, i) => c.padEnd(w[i])).join('  ')));
  for (const r of rows) {
    console.log('  ' + cols.map((c, i) => {
      const v = String(r[c] ?? '');
      return v + ' '.repeat(Math.max(0, w[i] - strip(v).length));
    }).join('  '));
  }
}

async function ask(q, d = '') {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question(`${q}${d ? C.dim(` [${d}]`) : ''} `)).trim();
  rl.close();
  return a || d;
}
const confirm = async q => /^y(es)?$/i.test(await ask(`${q} ${C.dim('(y/N)')}`));

function wrap(s, w) {
  const out = []; let line = '';
  for (const word of String(s).split(/\s+/)) {
    if ((line + ' ' + word).trim().length > w) { out.push(line.trim()); line = word; }
    else line += ' ' + word;
  }
  if (line.trim()) out.push(line.trim());
  return out;
}

function openDb() {
  const { cfg } = loadConfig();
  const p = expand(cfg?.storage?.dbPath ?? '~/.praxis/praxis.db');
  if (!existsSync(p)) die(`no database at ${p}`);
  return new (require('better-sqlite3'))(p, { readonly: true });
}

const secretsFile = () => join(HOME, '.praxis', 'secrets.json');

/**
 * Prefer the OS keychain; fall back to a 0600 file.
 * The fallback is stated plainly rather than presented as equivalent: a file is
 * readable by anything running as this user, a keychain entry needs an unlock.
 */
function storeSecret(ref, value) {
  if (platform() === 'darwin') {
    const r = spawnSync('security', ['add-generic-password', '-U', '-a', 'praxis', '-s', `praxis.${ref}`, '-w', value]);
    if (r.status === 0) return 'macOS Keychain';
  }
  const f = secretsFile();
  mkdirSync(dirname(f), { recursive: true, mode: 0o700 });
  const cur = existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : {};
  cur[ref] = value;
  writeFileSync(f, JSON.stringify(cur, null, 2), { mode: 0o600 });
  chmodSync(f, 0o600);
  return `${f} (mode 600)`;
}

function listSecrets() {
  const out = new Set();
  const f = secretsFile();
  if (existsSync(f)) for (const k of Object.keys(JSON.parse(readFileSync(f, 'utf8')))) out.add(k);
  if (platform() === 'darwin') {
    const r = spawnSync('security', ['dump-keychain'], { encoding: 'utf8' });
    for (const m of (r.stdout ?? '').matchAll(/"svce"<blob>="praxis\.([^"]+)"/g)) out.add(m[1]);
  }
  for (const k of Object.keys(process.env)) {
    if (k.startsWith('PRAXIS_SECRET_')) out.add(k.slice(14).toLowerCase().replace(/_/g, '.'));
  }
  return [...out].sort();
}

const CAP_FOR = { log: null, now_ms: null, random: null, mem_get: 'memory:read', mem_put: 'memory:write',
                  fs_read: 'fs:read', fs_write: 'fs:write', http_fetch: 'net:https',
                  proc_spawn: 'shell:execute', cred_get: 'cred:read' };

const commands = {

async init() {
  const path = flag('--config', DEFAULT_CONFIG);
  if (existsSync(path) && !has('--force')) die(`config already exists at ${path}\n       pass --force to overwrite`);
  console.log(C.bold('\n  Praxis setup\n'));
  console.log(C.dim('  Everything runs on this machine. Nothing leaves it unless'));
  console.log(C.dim('  you allow it below.\n'));

  const workdir = await ask('  Working directory the agent may use:', '~/praxis-workspace');
  const enableFs = await confirm(`  Grant filesystem access to ${C.accent(workdir)} only?`);
  const enableHttp = await confirm('  Allow outbound HTTPS to an allowlist of hosts?');
  let hosts = [];
  if (enableHttp) hosts = (await ask('  Allowed hosts (comma separated):', 'api.github.com')).split(',').map(h => h.trim()).filter(Boolean);
  const allowRemote = await confirm('  Allow remote models for non-sensitive data? ' + C.dim('(secret:* never leaves regardless)'));

  const cfg = {
    version: 1,
    gateway: { host: '127.0.0.1', port: 7717, tokenFile: '~/.praxis/gateway.token' },
    storage: { dbPath: '~/.praxis/praxis.db', trashDir: '~/.praxis/trash' },
    policy: { file: join(ROOT, 'policy', 'default.policy.json') },
    baselines: [
      { name: 'chat-default',
        resources: ['memory:*', ...(enableFs ? [`fs:read:${workdir}/**`, `fs:write:${workdir}/**`] : [])],
        verbs: enableFs ? ['read', 'write'] : ['read'],
        labels: ['public:*', 'personal:contacts', 'personal:workspace'],
        budget: { usd: 0.5, toolCalls: 40, wallMs: 300000 }, maxDepth: 2 },
      { name: 'cron-readonly', resources: ['memory:*'], verbs: ['read'], labels: ['public:*'],
        budget: { usd: 0.1, toolCalls: 10, wallMs: 120000 }, maxDepth: 1 },
      { name: 'stranger', resources: [], verbs: ['read'], labels: ['public:*'],
        budget: { usd: 0.02, toolCalls: 2, wallMs: 30000 }, maxDepth: 0 },
    ],
    channels: [{ id: 'webchat', kind: 'webchat', enabled: true, baseline: 'chat-default', unknownSenderPolicy: 'isolated' }],
    tools: {
      fs: { enabled: enableFs, roots: enableFs ? [workdir] : [], followSymlinks: false },
      http: { enabled: enableHttp, allowHosts: hosts },
      shell: { enabled: false, allowCommands: [] },
      nodes: { notify: true, screenshot: false, camera: false },
    },
    jobs: [],
    scheduler: { tickMs: 1000, heartbeatMs: 60000, dailyUsdCap: 2.0 },
    models: {
      backend: 'ollama',
      quarantine: 'gpt-oss:20b',
      planner: 'gpt-oss:20b',
      allowRemote,
    },
  };

  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, require('yaml').stringify(cfg), { mode: 0o600 });
  if (enableFs) mkdirSync(expand(workdir), { recursive: true });

  console.log(`\n  ${C.ok('\u2713')} wrote ${path}\n`);
  console.log(`  ${C.bold('What the agent can reach:')}`);
  console.log(`    filesystem  ${enableFs ? workdir : C.dim('nothing')}`);
  console.log(`    network     ${hosts.length ? hosts.join(', ') : C.dim('nothing')}`);
  console.log(`    shell       ${C.dim('disabled')}`);
  console.log(`    models      ${allowRemote ? 'local + remote' : 'local only'}`);
  console.log(`\n  Next: ${C.accent('praxis start')} then ${C.accent('praxis ui')}\n`);
},

async start() {
  const { path } = loadConfig();
  const entry = join(ROOT, 'packages', 'runtime', 'src', 'main.mts');
  const args = [entry, '--config', path];
  const env = { ...process.env, PRAXIS_CONFIG: path };
  const runner = existsSync(join(ROOT, 'node_modules', '.bin', 'tsx'))
    ? { bin: join(ROOT, 'node_modules', '.bin', 'tsx'), args }
    : { bin: process.execPath, args: ['--experimental-strip-types', ...args] };

  if (has('--foreground')) {
    const p = spawn(runner.bin, runner.args, { stdio: 'inherit', env });
    p.on('exit', c => process.exit(c ?? 0));
    return;
  }
  const out = join(HOME, '.praxis', 'daemon.log');
  mkdirSync(dirname(out), { recursive: true, mode: 0o700 });
  const fd = openSync(out, 'a');
  const p = spawn(runner.bin, runner.args, { detached: true, stdio: ['ignore', fd, fd], env });
  p.unref();
  writeFileSync(join(HOME, '.praxis', 'daemon.pid'), String(p.pid), { mode: 0o600 });
  console.log(`  ${C.ok('\u2713')} daemon started (pid ${p.pid}), logging to ${out}`);
  console.log(`    ${C.accent('praxis doctor')} to check it came up healthy`);
},

async stop() {
  const pidFile = join(HOME, '.praxis', 'daemon.pid');
  if (!existsSync(pidFile)) die('no pid file; the daemon does not appear to be running');
  const pid = Number(readFileSync(pidFile, 'utf8').trim());
  try { process.kill(pid, 'SIGTERM'); console.log(`  ${C.ok('\u2713')} sent SIGTERM to ${pid}`); }
  catch { die(`process ${pid} is not running`); }
},

async status() {
  const s = await api('/status');
  console.log();
  console.log(`  ledger      seq ${s.ledgerSeq}  head ${C.dim(s.ledgerHead)}`);
  console.log(`  sessions    ${s.sessions} live`);
  console.log(`  outbox      ${s.outbox.pending} queued, ${s.outbox.delivered} delivered` + (s.outbox.dropped ? C.fail(`, ${s.outbox.dropped} dropped`) : ''));
  console.log(`  scheduler   ${s.scheduler.enabled}/${s.scheduler.jobs} jobs enabled, $${s.scheduler.spentTodayUsd.toFixed(2)} today`);
  console.log(`  channels    ${s.channels.map(c => c.ok ? C.ok(c.id) : C.fail(c.id)).join(' ')}`);
  if (s.models) {
    const m = s.models;
    console.log(`  models      quarantine ${m.quarantine.ok ? C.ok('up') : C.fail('down')} ` +
                `${C.dim(m.quarantine.detail)}`);
    console.log(`              planner    ${m.planner.ok ? C.ok('up') : C.warn('down')} ` +
                `${C.dim(m.planner.detail)}`);
  }
  console.log(`  tools       ${(s.tools ?? []).length ? s.tools.join(', ') : C.dim('none')}`);
  console.log(`  uptime      ${Math.round(s.uptimeMs / 60000)}m`);
  if (s.frozen) console.log(`\n  ${C.fail('FROZEN')} - all effectors halted. ${C.accent('praxis resume')} to release.`);
  if (s.configStaged) console.log(`\n  ${C.warn('!')} a config change is staged. ${C.accent('praxis config diff')}`);
  console.log();
},

async doctor() {
  const r = await api('/doctor');
  const icon = { ok: C.ok('\u2713'), warn: C.warn('!'), fail: C.fail('\u2717') };
  console.log();
  for (const c of r.checks) {
    console.log(`  ${icon[c.status]} ${c.name.padEnd(22)} ${c.detail}`);
    if (c.remedy) for (const l of wrap(c.remedy, 74)) console.log(C.dim(`      ${l}`));
  }
  const f = r.checks.filter(c => c.status === 'fail').length;
  const w = r.checks.filter(c => c.status === 'warn').length;
  console.log(`\n  ${r.ok ? C.ok('healthy') : C.fail('unhealthy')} - ${r.checks.length} checks, ${f} failed, ${w} warnings\n`);
  if (!r.ok) process.exit(1);
},

async ui() {
  const { cfg } = loadConfig();
  const url = `http://${cfg?.gateway?.host ?? '127.0.0.1'}:${cfg?.gateway?.port ?? 7717}/ui#token=${tokenFor(cfg)}`;
  const opener = platform() === 'darwin' ? 'open' : platform() === 'win32' ? 'start' : 'xdg-open';
  console.log(`  opening ${C.dim(url.replace(/#token=.*/, '#token=<redacted>'))}`);
  spawn(opener, [url], { detached: true, stdio: 'ignore' }).unref();
},

async chat() {
  const message = argv.slice(1).filter(a => !a.startsWith('-')).join(' ');
  if (message) { await api('/chat', { method: 'POST', body: { text: message } }); console.log(`  ${C.ok('\u2713')} sent`); return; }
  console.log(C.dim('  interactive chat - ctrl-c to exit\n'));
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  for (;;) {
    const line = (await rl.question(C.accent('> '))).trim();
    if (line) await api('/chat', { method: 'POST', body: { text: line } });
  }
},

async sessions() {
  const { sessions } = await api('/sessions');
  console.log();
  table(sessions.map(s => ({ kind: s.kind, id: s.id, title: String(s.title).slice(0, 30),
    spent: `$${Number(s.spent.usd).toFixed(3)}/${s.budget.usd}`,
    calls: `${s.spent.toolCalls}/${s.budget.toolCalls}`, status: s.status })),
    ['kind', 'id', 'title', 'spent', 'calls', 'status']);
  console.log();
},

async models() {
  const s = await api('/status');
  const m = s.models ?? {};
  console.log();
  console.log(`  quarantine  ${m.quarantine?.ok ? C.ok('reachable') : C.fail('unreachable')}  ${m.quarantine?.detail ?? ''}`);
  console.log(C.dim('              reads untrusted text; holds no capability'));
  console.log(`  planner     ${m.planner?.ok ? C.ok('reachable') : C.warn('unreachable')}  ${m.planner?.detail ?? ''}`);
  console.log(C.dim('              holds authority; never sees untrusted text'));
  if (!m.planner?.ok) {
    console.log(C.dim('\n  Without a planner the agent answers but cannot use tools.'));
  }
  console.log();
},

async channels() {
  const { channels } = await api('/channels');
  console.log();
  table(channels.map(c => ({ id: c.id, kind: c.kind, ok: c.ok ? C.ok('yes') : C.fail('no'), detail: c.detail.slice(0, 54) })), ['id', 'kind', 'ok', 'detail']);
  console.log();
},

async jobs() {
  const { jobs } = await api('/jobs');
  console.log();
  table(jobs.map(j => ({ id: j.id, name: j.name, cron: j.cron,
    next: j.next ? new Date(j.next).toISOString().replace('T', ' ').slice(0, 19) : 'never',
    enabled: j.enabled ? 'yes' : C.dim('no') })), ['id', 'name', 'cron', 'next', 'enabled']);
  console.log();
},

async job() {
  const action = sub, id = argv[2];
  if (!id) die('usage: praxis job run|enable|disable <id>');
  if (action === 'run') { await api(`/jobs/${id}/run`, { method: 'POST' }); console.log(`  ${C.ok('\u2713')} fired ${id}`); }
  else if (action === 'enable' || action === 'disable') {
    await api(`/jobs/${id}/enable`, { method: 'POST', body: { enabled: action === 'enable' } });
    console.log(`  ${C.ok('\u2713')} ${id} ${action}d`);
  } else die('usage: praxis job run|enable|disable <id>');
},

async pair() {
  const p = await api('/pair', { method: 'POST', body: { role: flag('--role', 'operator') } });
  console.log(`\n  Pairing code: ${C.bold(C.accent(p.code))}`);
  console.log(C.dim(`  role ${p.role}, expires in ${Math.round((p.expiresAt - Date.now()) / 1000)}s`));
  console.log(C.dim('\n  Enter it on the new device. Single use. Read it aloud only to'));
  console.log(C.dim('  someone you intend to give this level of access.\n'));
},

async devices() {
  const r = await api('/devices');
  console.log();
  table(r.devices.map(d => ({ id: d.id, name: d.name, role: d.role,
    lastSeen: d.lastSeenAt ? new Date(d.lastSeenAt).toISOString().slice(0, 19) : 'never',
    status: d.revokedAt ? C.fail('revoked') : C.ok('active') })), ['id', 'name', 'role', 'lastSeen', 'status']);
  if (r.pending.length) console.log(C.dim(`\n  ${r.pending.length} pairing code(s) outstanding`));
  console.log();
},

async revoke() {
  if (!sub) die('usage: praxis revoke <deviceId>');
  await api(`/devices/${sub}/revoke`, { method: 'POST' });
  console.log(`  ${C.ok('\u2713')} revoked ${sub}`);
},

async panic() {
  await api('/panic', { method: 'POST', body: { reason: argv.slice(1).join(' ') || 'operator request' } });
  console.log(`  ${C.fail('FROZEN')} - every effector halted. Reads continue.`);
  console.log(C.dim(`  ${C.accent('praxis resume')} when you are ready.`));
},

async resume() {
  await api('/unpanic', { method: 'POST' });
  console.log(`  ${C.ok('\u2713')} effectors released`);
},

async config() {
  if (sub === 'show') { console.log(require('yaml').stringify((await api('/config')).effective)); }
  else if (sub === 'diff') {
    const r = await api('/config');
    if (!r.staged) { console.log(`  ${C.ok('\u2713')} nothing staged`); return; }
    console.log(`\n  ${C.warn('Staged config widens what the agent can reach:')}\n`);
    const a = JSON.stringify(r.effective.tools, null, 2).split('\n');
    const b = JSON.stringify(r.staged.tools, null, 2).split('\n');
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if (a[i] !== b[i]) { if (a[i]) console.log(C.fail(`  - ${a[i].trim()}`)); if (b[i]) console.log(C.ok(`  + ${b[i].trim()}`)); }
    }
    console.log(`\n  ${C.accent('praxis config apply')} to accept.\n`);
  }
  else if (sub === 'apply') {
    if (!(await api('/config')).staged) { console.log('  nothing staged'); return; }
    if (!await confirm('  This grants the agent MORE access than it has now. Apply?')) { console.log('  cancelled'); return; }
    await api('/config/apply', { method: 'POST' });
    console.log(`  ${C.ok('\u2713')} applied`);
  }
  else die('usage: praxis config show|diff|apply');
},

async secret() {
  if (sub === 'set') {
    const ref = argv[2];
    if (!ref) die('usage: praxis secret set <ref> [value]');
    let value = argv[3];
    if (!value) {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      value = await rl.question(`  value for ${ref}: `);
      rl.close();
    }
    const where = storeSecret(ref, value.trim());
    console.log(`  ${C.ok('\u2713')} stored ${ref}`);
    console.log(C.dim(`    ${where}`));
  } else if (sub === 'list') {
    console.log();
    table(listSecrets().map(r => ({ ref: r, value: C.dim('(hidden)') })), ['ref', 'value']);
    console.log();
  } else die('usage: praxis secret set <ref> [value] | praxis secret list');
},

async skill() {
  if (sub === 'new') { const n = argv[2]; if (!n) die('usage: praxis skill new <name>'); scaffoldSkill(n); }
  else if (sub === 'build') {
    const p = argv[2] ?? '.';
    const c = spawn('cargo', ['build', '--release', '--target', 'wasm32-unknown-unknown', '--manifest-path', join(p, 'Cargo.toml')], { stdio: 'inherit' });
    c.on('exit', code => process.exit(code ?? 0));
  }
  else if (sub === 'verify' || sub === 'install') {
    const p = argv[2]; if (!p) die(`usage: praxis skill ${sub} <path>`);
    await verifySkill(p, sub === 'install');
  }
  else die('usage: praxis skill new|build|verify|install');
},

async verify() {
  const from = Number(flag('--from', 0));
  const { blake3 } = require('@noble/hashes/blake3');
  const db = openDb();
  const rows = db.prepare(`SELECT seq,payload,prev_hash,hash FROM ledger WHERE seq > ? ORDER BY seq`).all(from);
  let prev = from === 0 ? Buffer.alloc(32, 0) : db.prepare(`SELECT hash FROM ledger WHERE seq=?`).get(from)?.hash ?? Buffer.alloc(32, 0);
  const sort = v => Array.isArray(v) ? v.map(sort) : (v && typeof v === 'object') ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sort(v[k])])) : v;
  for (const r of rows) {
    if (!r.prev_hash.equals(prev)) die(`chain broken at seq ${r.seq}: prev_hash mismatch`);
    const h = blake3.create({ dkLen: 32 });
    h.update(prev);
    h.update(new TextEncoder().encode(JSON.stringify(sort(JSON.parse(r.payload.toString())))));
    if (!Buffer.from(h.digest()).equals(r.hash)) die(`chain broken at seq ${r.seq}: payload modified`);
    prev = r.hash;
  }
  console.log(`  ${C.ok('\u2713')} chain intact over ${rows.length} events`);
  console.log(C.dim(`    head ${prev.toString('hex').slice(0, 32)}...`));
},

async log() { tail(flag('--kind', null), Number(flag('-n', 25)), false); },
async denials() { tail('denial', Number(flag('-n', 20)), true); },

async rungs() {
  console.log();
  table(openDb().prepare(`SELECT kind,name,version,status,invocations,successes,reversals,promoted_by FROM rung ORDER BY name`).all(),
        ['kind', 'name', 'version', 'status', 'invocations', 'successes', 'reversals', 'promoted_by']);
  console.log();
},

async candidates() {
  console.log();
  table(openDb().prepare(`SELECT shape_hash AS shape, COUNT(*) AS runs,
    SUM(CASE WHEN outcome='success' THEN 1 ELSE 0 END) AS successes FROM trajectory
    GROUP BY shape_hash HAVING SUM(CASE WHEN outcome='success' THEN 1 ELSE 0 END) >= 5`).all(),
    ['shape', 'runs', 'successes']);
  console.log(C.dim('\n  Promotion still needs every gate to pass and a human to approve.\n'));
},

async tui() {
  const p = spawn(process.execPath, [join(ROOT, 'bin', 'praxis-tui.mjs'), ...argv.slice(1)], { stdio: 'inherit' });
  p.on('exit', c => process.exit(c ?? 0));
},

async channel() {
  if (sub !== 'add') die('usage: praxis channel add <telegram|slack|discord|whatsapp|imessage>');
  const kind = argv[2];
  const guides = {
    telegram: ['1. Message @BotFather on Telegram', '2. Send /newbot and follow the prompts',
               '3. praxis secret set telegram.token <token>'],
    slack: ['1. Create an app at api.slack.com/apps', '2. Add chat:write and im:history scopes',
            '3. Install to your workspace', '4. praxis secret set slack.bot_token xoxb-...',
            '5. praxis secret set slack.signing_secret <from Basic Information>'],
    discord: ['1. Create an app at discord.com/developers/applications', '2. Add a bot, copy the token',
              '3. praxis secret set discord.bot_token <token>', '4. praxis secret set discord.public_key <key>'],
    whatsapp: ['1. Set up WhatsApp Cloud API in Meta Business',
               '2. praxis secret set whatsapp.access_token <token>',
               '3. praxis secret set whatsapp.phone_number_id <id>',
               '4. praxis secret set whatsapp.app_secret <secret>',
               '5. praxis secret set whatsapp.verify_token <any string you choose>', '',
               'Without app_secret, inbound webhooks cannot be verified and are refused.'],
    imessage: ['macOS only.', '1. System Settings > Privacy & Security > Full Disk Access',
               '2. Add your terminal (or the praxis binary)', '',
               "Note: this reads Apple's private chat.db schema, which changes without",
               'notice. Expect to re-check it after macOS updates.'],
  };
  if (!guides[kind]) die(`unknown channel kind '${kind}'`);
  console.log(`\n  ${C.bold(`Setting up ${kind}`)}\n`);
  for (const l of guides[kind]) console.log(l ? `  ${l}` : '');
  console.log(`\n  Then add to ${C.accent('channels:')} in your config:\n`);
  console.log(C.dim(`    - id: ${kind}\n      kind: ${kind}\n      enabled: true\n      baseline: chat-default\n      credentialRef: ${kind}\n      allowedPrincipals: []   # empty means every sender is a stranger\n      unknownSenderPolicy: ignore\n`));
  console.log(C.dim('  Enabling a channel widens access, so it is staged and needs'));
  console.log(C.dim(`  ${C.accent('praxis config apply')} to take effect.\n`));
},

help() { process.stdout.write(USAGE); },
};

function tail(kind, n, verbose) {
  const db = openDb();
  const rows = db.prepare(`SELECT seq,ts,actor,kind,payload FROM ledger ${kind ? 'WHERE kind=?' : ''} ORDER BY seq DESC LIMIT ?`)
    .all(...(kind ? [kind, n] : [n])).reverse();
  console.log();
  for (const r of rows) {
    const p = JSON.parse(r.payload.toString());
    console.log(`  ${C.dim(String(r.seq).padStart(5))} ${new Date(r.ts).toISOString().slice(11, 19)} ${r.actor.padEnd(24)} ${(p.op ?? r.kind)}`);
    if (verbose && (p.reason || p.detail)) for (const l of wrap(String(p.reason ?? p.detail), 68)) console.log(C.dim(`        ${l}`));
  }
  console.log();
}

function scaffoldSkill(name) {
  const dir = join(process.cwd(), name);
  if (existsSync(dir)) die(`${dir} already exists`);
  mkdirSync(join(dir, 'src'), { recursive: true });
  mkdirSync(join(dir, 'evals'), { recursive: true });

  writeFileSync(join(dir, 'Cargo.toml'), `[package]
name = "${name}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
serde = { version = "1", default-features = false, features = ["alloc", "derive"] }
serde_json = { version = "1", default-features = false, features = ["alloc"] }

[profile.release]
opt-level = "z"
lto = true
panic = "abort"
strip = true
`);

  writeFileSync(join(dir, 'skill.toml'), `[skill]
name      = "${name}"
version   = "0.1.0"
publisher = "local"
trust     = "local_dev"
runtime   = "wasm"

[capabilities]
# Declare ONLY what src/lib.rs actually imports. Install-time verification
# enumerates the binary's imports and fails if this list does not match:
#   importing something undeclared -> UNDECLARED IMPORT
#   declaring something unused     -> OVER-DECLARED
# Both are errors, so the permission prompt a user sees is exactly what the
# code can do -- no more and no less.
required = [
  { cap = "memory:read",  scope = "self", why = "read cached state" },
  { cap = "memory:write", scope = "self", why = "cache results", reversible = true },
]
forbidden = ["cred:read", "shell:execute", "net:https"]

[dataflow]
reads           = []
emits           = []
egress          = []
max_sensitivity = "personal"

[limits]
memory_mb     = 16
fuel          = 50000000
wall_clock_ms = 5000
net_bytes     = 0

[effects]
side_effect_class = "local_mutating"
reversible        = true
preview           = "preview"
compensate        = "compensate"

[eval]
suite    = "./evals/*.yaml"
min_pass = 0.95
`);

  writeFileSync(join(dir, 'src', 'lib.rs'), `//! ${name} -- a Praxis skill.
//!
//! The extern block below IS the permission manifest. It is statically
//! enumerable from the compiled binary, so the host proves at install time that
//! this skill cannot do anything the block does not name.

#![no_std]
extern crate alloc;

use alloc::alloc::{alloc as raw_alloc, dealloc as raw_dealloc, Layout};
use alloc::string::String;
use core::slice;
use serde::{Deserialize, Serialize};

#[link(wasm_import_module = "praxis_host")]
extern "C" {
    fn log(level: u32, ptr: u32, len: u32);
    fn now_ms() -> u64;
    fn mem_get(key_ptr: u32, key_len: u32) -> u64;
    fn mem_put(key_ptr: u32, key_len: u32, val_ptr: u32, val_len: u32);
    // No fs_read. No http_fetch. No proc_spawn. No cred_get.
    // Their absence is the security guarantee, and it is machine-checkable.
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }

#[no_mangle]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len == 0 || len > 16 * 1024 * 1024 { return 0; }
    unsafe {
        let layout = Layout::from_size_align_unchecked(len as usize + 8, 8);
        let p = raw_alloc(layout);
        if p.is_null() { return 0; }
        (p as *mut u64).write(len as u64);
        (p as usize + 8) as u32
    }
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: u32, len: u32) {
    if ptr == 0 { return; }
    unsafe {
        let layout = Layout::from_size_align_unchecked(len as usize + 8, 8);
        raw_dealloc((ptr as usize - 8) as *mut u8, layout);
    }
}

fn read_input(ptr: u32, len: u32) -> &'static [u8] {
    unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) }
}

fn write_output<T: Serialize>(v: &T) -> u64 {
    let json = serde_json::to_string(v).unwrap_or_else(|_| String::from("{}"));
    let b = json.as_bytes();
    let p = alloc(b.len() as u32);
    if p == 0 { return 0; }
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), p as *mut u8, b.len()) };
    ((p as u64) << 32) | (b.len() as u64)
}

#[derive(Deserialize)]
struct Args { #[serde(default)] input: String }

#[derive(Serialize)]
struct Out { result: String }

#[no_mangle]
pub extern "C" fn preview(ptr: u32, len: u32) -> u64 {
    let _ = read_input(ptr, len);
    write_output(&Out { result: String::from("no changes") })
}

#[no_mangle]
pub extern "C" fn execute(ptr: u32, len: u32) -> u64 {
    let args: Args = match serde_json::from_slice(read_input(ptr, len)) {
        Ok(a) => a,
        Err(_) => return write_output(&Out { result: String::from("invalid args") }),
    };
    let msg = "${name}: running";
    unsafe { log(1, msg.as_ptr() as u32, msg.len() as u32) };
    let _ = unsafe { now_ms() };
    write_output(&Out { result: args.input })
}

#[no_mangle]
pub extern "C" fn compensate(ptr: u32, len: u32) -> u64 {
    let _ = read_input(ptr, len);
    write_output(&Out { result: String::from("undone") })
}
`);

  writeFileSync(join(dir, 'evals', 'basic.yaml'), `suite: ${name}-basic
cases:
  - name: echoes its input
    input:  { input: "hello" }
    expect: { result: "hello" }
`);

  console.log(`\n  ${C.ok('\u2713')} scaffolded ${C.accent(name)}\n`);
  console.log(`    ${dir}/`);
  console.log(`      Cargo.toml   skill.toml   src/lib.rs   evals/basic.yaml\n`);
  console.log(`  Next:`);
  console.log(`    ${C.accent(`praxis skill build ${name}`)}`);
  console.log(`    ${C.accent(`praxis skill verify ${name}`)}`);
  console.log(`    ${C.accent(`praxis skill install ${name}`)}\n`);
}

async function verifySkill(path, install) {
  const manifestPath = join(path, 'skill.toml');
  if (!existsSync(manifestPath)) die(`no skill.toml at ${manifestPath}`);

  const wasmDir = join(path, 'target', 'wasm32-unknown-unknown', 'release');
  const wasm = existsSync(wasmDir) ? readdirSync(wasmDir).find(f => f.endsWith('.wasm')) : null;
  if (!wasm) die(`no compiled wasm - run ${C.accent(`praxis skill build ${path}`)} first`);

  const bytes = readFileSync(join(wasmDir, wasm));
  const imports = WebAssembly.Module.imports(new WebAssembly.Module(bytes));

  console.log(`\n  ${C.bold(wasm)}  ${C.dim(`${bytes.length} bytes`)}\n`);
  console.log(`  ${C.bold('This skill can call:')}`);
  for (const i of imports) {
    const cap = CAP_FOR[i.name];
    console.log(`    ${i.name.padEnd(14)} ${cap ? C.warn(cap) : C.dim('(no capability)')}`);
  }

  const declared = [...readFileSync(manifestPath, 'utf8').matchAll(/cap\s*=\s*"([^"]+)"/g)].map(m => m[1]);
  const used = [...new Set(imports.map(i => CAP_FOR[i.name]).filter(Boolean))];
  const undeclared = used.filter(c => !declared.some(d => d.startsWith(c)));
  const over = declared.filter(d => !used.some(u => d.startsWith(u)));

  console.log();
  if (undeclared.length) console.log(`  ${C.fail('\u2717')} UNDECLARED: the binary uses ${undeclared.join(', ')} but skill.toml does not declare it`);
  if (over.length) {
    console.log(`  ${C.fail('\u2717')} OVER-DECLARED: skill.toml asks for ${over.join(', ')} but no import uses it`);
    console.log(C.dim('      Remove it so the permission prompt matches what the code can do.'));
  }
  if (!undeclared.length && !over.length) console.log(`  ${C.ok('\u2713')} imports match the declared capabilities exactly`);
  else if (install) die('refusing to install');

  if (install) {
    if (!await confirm('\n  Install with these permissions?')) { console.log('  cancelled'); return; }
    console.log(`  ${C.ok('\u2713')} installed`);
  }
  console.log();
}

const handler = commands[cmd ?? 'help'];
if (!handler) {
  process.stderr.write(`${C.fail('praxis:')} unknown command '${cmd}'\n\n`);
  process.stdout.write(USAGE);
  process.exit(1);
}
try { await handler(); }
catch (e) {
  if (e?.code === 'ERR_USE_AFTER_CLOSE' || e?.message === 'canceled') process.exit(0);
  die(e?.message ?? String(e));
}
