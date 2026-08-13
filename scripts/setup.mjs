#!/usr/bin/env node
/**
 * praxis setup — get from `git clone` to a running daemon.
 *
 * Checks prerequisites, builds fixtures, creates the state directory, and tells
 * you exactly what is missing rather than failing halfway through a later step.
 * It does NOT start anything or grant anything: setup and consent are separate.
 */

import { existsSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const C = {
  dim: (s) => `\x1b[2m${s}\x1b[0m`, bold: (s) => `\x1b[1m${s}\x1b[0m`,
  ok: (s) => `\x1b[32m${s}\x1b[0m`, warn: (s) => `\x1b[33m${s}\x1b[0m`,
  fail: (s) => `\x1b[31m${s}\x1b[0m`, accent: (s) => `\x1b[36m${s}\x1b[0m`,
};
const say = (s = '') => console.log(s ? `  ${s}` : '');
const ok = (s) => say(`${C.ok('\u2713')} ${s}`);
const warn = (s) => say(`${C.warn('!')} ${s}`);
const bad = (s) => say(`${C.fail('\u2717')} ${s}`);

let fatal = 0;

console.log(`\n${C.bold('Praxis setup')}\n`);

// ---- runtime --------------------------------------------------------------
const major = Number(process.versions.node.split('.')[0]);
if (major >= 22) ok(`node ${process.version} on ${platform()}`);
else { bad(`node ${process.version} is too old; Praxis needs 22+`); fatal++; }

// Running the agent as root would give every prompt injection root.
if (typeof process.getuid === 'function' && process.getuid() === 0) {
  warn('running as root — Praxis should run as your own user, with your own authority');
}

// ---- dependencies ---------------------------------------------------------
if (!existsSync('node_modules')) {
  bad('dependencies are not installed');
  say(C.dim('    npm install'));
  fatal++;
} else {
  ok('dependencies installed');
  // better-sqlite3 is native: a mismatched ABI shows up here, not at 3am.
  const probe = spawnSync(process.execPath,
    ['-e', "new (require('better-sqlite3'))(':memory:').close()"],
    { encoding: 'utf8' });
  if (probe.status === 0) ok('better-sqlite3 native module loads');
  else {
    bad('better-sqlite3 failed to load (usually a Node version change)');
    say(C.dim('    npm rebuild better-sqlite3'));
    fatal++;
  }
}

// ---- wasm fixtures --------------------------------------------------------
if (existsSync('fixtures/compliant.wasm') && existsSync('fixtures/hostile.wasm')) {
  ok('wasm fixtures present');
} else if (existsSync('node_modules/wabt')) {
  try {
    execFileSync(process.execPath, ['scripts/build-wasm-fixtures.mjs'], { stdio: 'pipe' });
    ok('wasm fixtures built');
  } catch {
    warn('could not build wasm fixtures; the skill-verification tests will fail');
    say(C.dim('    npm run build:fixtures'));
  }
} else {
  warn('wabt not installed; skipping wasm fixtures');
}

// ---- state directory ------------------------------------------------------
const stateDir = join(homedir(), '.praxis');
mkdirSync(stateDir, { recursive: true, mode: 0o700 });
ok(`state directory ${C.dim(stateDir)} (mode 700)`);

// ---- workspace ------------------------------------------------------------
// Created up front so the example config's fs roots resolve on a fresh machine.
const workspace = join(homedir(), 'praxis-workspace');
if (!existsSync(workspace)) {
  mkdirSync(workspace, { recursive: true });
  writeFileSync(join(workspace, 'README.md'),
    '# Praxis workspace\n\n' +
    'The only directory the agent can read or write, per `tools.fs.roots` in\n' +
    'your config. Everything outside it is denied by the path jail, and\n' +
    '`~/.ssh`, `~/.aws` and similar are denied even if you add them as roots.\n');
  ok(`workspace ${C.dim(workspace)} created`);
} else {
  ok(`workspace ${C.dim(workspace)} exists`);
}

// ---- config ---------------------------------------------------------------
const userConfig = join(stateDir, 'praxis.yaml');
if (existsSync(userConfig)) {
  ok(`config ${C.dim(userConfig)}`);
} else {
  warn('no personal config yet');
  say(C.dim(`    node bin/praxis.mjs init       ${C.dim('# interactive, asks before granting anything')}`));
  say(C.dim(`    or: PRAXIS_CONFIG=$PWD/config/praxis.yaml   ${C.dim('# use the checked-in example')}`));
}

// ---- model backend --------------------------------------------------------
async function probeModel() {
  const urls = [
    ['ollama', 'http://127.0.0.1:11434/api/tags'],
    ['llama.cpp', 'http://127.0.0.1:8080/v1/models'],
  ];
  for (const [name, url] of urls) {
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), 1200);
      const r = await fetch(url, { signal: ctl.signal });
      clearTimeout(t);
      if (r.ok) {
        const j = await r.json();
        const models = (j.models ?? []).map((m) => m.name)
          .concat((j.data ?? []).map((m) => m.id));
        ok(`${name} reachable${models.length ? ` (${models.slice(0, 3).join(', ')})` : ''}`);
        return true;
      }
    } catch { /* not running */ }
  }
  return false;
}

if (!(await probeModel())) {
  warn('no local model server reachable');
  say(C.dim('    Praxis will still start and stay secure, but cannot compose replies.'));
  say(C.dim('    ollama serve && ollama pull qwen2.5:7b && ollama pull qwen2.5:14b'));
  say(C.dim('    or, with no GPU:  node tests/fixtures/fake-model-server.mjs 8099'));
  say(C.dim('                      then set models.backend: llamacpp, baseUrl: http://127.0.0.1:8099'));
}

// ---- summary --------------------------------------------------------------
console.log();
if (fatal > 0) {
  console.log(`  ${C.fail('setup incomplete')} — fix the items above, then re-run ${C.accent('npm run setup')}\n`);
  process.exit(1);
}

console.log(`  ${C.ok('ready')}\n`);
console.log(`  ${C.bold('Next')}`);
say(`${C.accent('node bin/praxis.mjs init')}      choose what the agent may reach`);
say(`${C.accent('node bin/praxis.mjs start')}     start the daemon`);
say(`${C.accent('node bin/praxis.mjs doctor')}    confirm it came up healthy`);
say(`${C.accent('node bin/praxis.mjs ui')}        open the Control UI`);
console.log();
