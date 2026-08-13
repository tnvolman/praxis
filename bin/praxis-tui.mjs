#!/usr/bin/env node
/**
 * praxis-tui -- terminal interface.
 *
 * Raw ANSI, zero dependencies. A control surface for a security daemon should
 * not pull in a UI framework and its transitive tree: every package here is
 * something that runs with your terminal's privileges.
 *
 * Layout: status bar, scrollback, input line. Live via SSE, resumed by seq so a
 * dropped connection loses nothing.
 */

import { readFileSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { homedir } from 'node:os';
import { createRequire } from 'node:module';
import { stdin, stdout } from 'node:process';

const require = createRequire(import.meta.url);
const HOME = homedir();
const CONFIG = process.env.PRAXIS_CONFIG ?? join(HOME, '.praxis', 'praxis.yaml');

const expand = p => p.startsWith('~/') ? resolve(HOME, p.slice(2)) : p;
if (!existsSync(CONFIG)) { process.stderr.write(`no config at ${CONFIG}\n`); process.exit(1); }
const cfg = require('yaml').parse(readFileSync(CONFIG, 'utf8'));
const HOST = cfg?.gateway?.host ?? '127.0.0.1';
const PORT = cfg?.gateway?.port ?? 7717;
const tokenPath = expand(cfg?.gateway?.tokenFile ?? '~/.praxis/gateway.token');
if (!existsSync(tokenPath)) { process.stderr.write('no gateway token; is the daemon running?\n'); process.exit(1); }
const TOKEN = readFileSync(tokenPath, 'utf8').trim();
const BASE = `http://${HOST}:${PORT}`;

const ESC = '\x1b[';
const A = {
  clear: `${ESC}2J`, home: `${ESC}H`, hide: `${ESC}?25l`, show: `${ESC}?25h`,
  alt: `${ESC}?1049h`, unalt: `${ESC}?1049l`, reset: `${ESC}0m`,
  dim: `${ESC}2m`, bold: `${ESC}1m`, rev: `${ESC}7m`,
  fg: n => `${ESC}3${n}m`, at: (r, c) => `${ESC}${r};${c}H`, el: `${ESC}K`,
};
const CY = A.fg(6), GR = A.fg(2), RD = A.fg(1), YE = A.fg(3);

let rows = stdout.rows || 24;
let cols = stdout.columns || 80;
const lines = [];
let input = '';
let cursor = 0;
let status = { text: 'connecting…', ok: false };
let lastSeq = 0;
let scroll = 0;
const history = [];
let histIdx = -1;

function push(kind, text, who = '') {
  const prefix = { you: `${CY}you${A.reset} `, error: `${RD}!${A.reset} `,
                   status: `${A.dim}·${A.reset} `, tool_call: `${YE}tool${A.reset} `,
                   done: '' }[kind] ?? '';
  for (const raw of String(text).split('\n')) {
    for (const w of wrapText(raw, cols - 4)) {
      lines.push((who ? `${A.dim}${who}${A.reset} ` : prefix) + w);
    }
  }
  while (lines.length > 2000) lines.shift();
  scroll = 0;
  render();
}

function wrapText(s, width) {
  if (s.length <= width) return [s];
  const out = []; let line = '';
  for (const word of s.split(' ')) {
    if ((line + ' ' + word).trim().length > width) { out.push(line.trim()); line = word; }
    else line += ' ' + word;
  }
  if (line.trim()) out.push(line.trim());
  return out.length ? out : [''];
}

function render() {
  const bodyRows = rows - 2;
  const start = Math.max(0, lines.length - bodyRows - scroll);
  const view = lines.slice(start, start + bodyRows);

  let out = A.home;
  // status bar
  const dot = status.ok ? `${GR}●${A.reset}` : `${RD}●${A.reset}`;
  const bar = ` ${dot} ${A.bold}praxis${A.reset} ${A.dim}${HOST}:${PORT}${A.reset}  ${status.text}`;
  out += A.at(1, 1) + A.el + bar.slice(0, cols + 40);

  for (let i = 0; i < bodyRows; i++) {
    out += A.at(i + 2, 1) + A.el + (view[i] ?? '');
  }

  const prompt = `${CY}>${A.reset} `;
  out += A.at(rows, 1) + A.el + prompt + input;
  out += A.at(rows, 3 + cursor);
  stdout.write(out);
}

async function api(path, opts = {}) {
  const res = await fetch(BASE + path, {
    method: opts.method ?? 'GET',
    headers: { authorization: `Bearer ${TOKEN}`, ...(opts.body ? { 'content-type': 'application/json' } : {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const t = await res.text();
  try { return JSON.parse(t); } catch { return { raw: t }; }
}

async function stream() {
  for (;;) {
    try {
      const res = await fetch(`${BASE}/events?lastEventId=${lastSeq}`, {
        headers: { authorization: `Bearer ${TOKEN}`, accept: 'text/event-stream' },
      });
      if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
      status = { text: 'connected', ok: true }; render();

      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          if (block.startsWith(':')) continue;
          const ev = /^event: (.+)$/m.exec(block)?.[1];
          const data = /^data: (.+)$/m.exec(block)?.[1];
          if (!data) continue;
          if (ev === 'fragment') {
            const f = JSON.parse(data);
            lastSeq = Math.max(lastSeq, f.seq);
            push(f.kind, f.body);
          } else if (ev === 'presence') {
            status = { text: JSON.parse(data).state === 'typing' ? 'thinking…' : 'connected', ok: true };
            render();
          }
        }
      }
    } catch (e) {
      status = { text: `reconnecting (${String(e.message ?? e).slice(0, 30)})`, ok: false };
      render();
    }
    // Reconnect and resume from lastSeq: nothing produced while we were away is lost.
    await new Promise(r => setTimeout(r, 2000));
  }
}

async function submit(text) {
  if (!text.trim()) return;
  history.push(text); histIdx = history.length;

  if (text.startsWith('/')) {
    const [c, ...rest] = text.slice(1).split(' ');
    if (c === 'quit' || c === 'q') { cleanup(); process.exit(0); }
    if (c === 'clear') { lines.length = 0; render(); return; }
    if (c === 'status') {
      const s = await api('/status');
      push('status', `ledger seq ${s.ledgerSeq} · ${s.sessions} sessions · ` +
                     `${s.outbox.pending} queued · ${s.scheduler.enabled}/${s.scheduler.jobs} jobs` +
                     (s.frozen ? ' · FROZEN' : ''));
      return;
    }
    if (c === 'doctor') {
      const r = await api('/doctor');
      for (const chk of r.checks) {
        const i = chk.status === 'ok' ? `${GR}✓${A.reset}` : chk.status === 'warn' ? `${YE}!${A.reset}` : `${RD}✗${A.reset}`;
        push('status', `${i} ${chk.name.padEnd(20)} ${chk.detail}`);
      }
      return;
    }
    if (c === 'panic') {
      await api('/panic', { method: 'POST', body: { reason: rest.join(' ') || 'tui' } });
      push('error', 'FROZEN — every effector halted.');
      return;
    }
    if (c === 'resume') { await api('/unpanic', { method: 'POST' }); push('status', 'effectors released'); return; }
    if (c === 'sessions') {
      const { sessions } = await api('/sessions');
      if (!sessions.length) push('status', 'no live sessions');
      for (const s of sessions) push('status', `${s.kind} ${s.id} · ${s.title} · $${Number(s.spent.usd).toFixed(3)}/${s.budget.usd}`);
      return;
    }
    if (c === 'jobs') {
      const { jobs } = await api('/jobs');
      if (!jobs.length) push('status', 'no jobs scheduled');
      for (const j of jobs) push('status', `${j.name} · ${j.cron} · next ${j.next ?? 'never'}`);
      return;
    }
    if (c === 'help') {
      push('status', '/status /doctor /sessions /jobs /panic /resume /clear /quit');
      return;
    }
    push('error', `unknown command /${c} — try /help`);
    return;
  }

  push('you', text);
  const r = await api('/chat', { method: 'POST', body: { text } });
  if (r.error) push('error', r.error);
}

function cleanup() {
  stdout.write(A.show + A.unalt);
  if (stdin.isTTY) stdin.setRawMode(false);
}

stdout.write(A.alt + A.clear + A.hide);
if (stdin.isTTY) stdin.setRawMode(true);
stdin.resume();
stdin.setEncoding('utf8');

stdout.on('resize', () => { rows = stdout.rows; cols = stdout.columns; render(); });

stdin.on('data', async (key) => {
  if (key === '\u0003') { cleanup(); process.exit(0); }          // ctrl-c
  else if (key === '\r' || key === '\n') { const t = input; input = ''; cursor = 0; render(); await submit(t); }
  else if (key === '\u007f' || key === '\b') { if (cursor > 0) { input = input.slice(0, cursor - 1) + input.slice(cursor); cursor--; } render(); }
  else if (key === '\u001b[D') { if (cursor > 0) cursor--; render(); }
  else if (key === '\u001b[C') { if (cursor < input.length) cursor++; render(); }
  else if (key === '\u001b[A') { if (histIdx > 0) { histIdx--; input = history[histIdx] ?? ''; cursor = input.length; } render(); }
  else if (key === '\u001b[B') { if (histIdx < history.length - 1) { histIdx++; input = history[histIdx] ?? ''; } else { histIdx = history.length; input = ''; } cursor = input.length; render(); }
  else if (key === '\u001b[5~') { scroll = Math.min(scroll + 10, Math.max(0, lines.length - (rows - 2))); render(); }
  else if (key === '\u001b[6~') { scroll = Math.max(0, scroll - 10); render(); }
  else if (key === '\u0015') { input = input.slice(cursor); cursor = 0; render(); }   // ctrl-u
  else if (key === '\u0001') { cursor = 0; render(); }                                // ctrl-a
  else if (key === '\u0005') { cursor = input.length; render(); }                      // ctrl-e
  else if (key >= ' ' && !key.startsWith('\u001b')) { input = input.slice(0, cursor) + key + input.slice(cursor); cursor += key.length; render(); }
});

process.on('exit', cleanup);
process.on('SIGTERM', () => { cleanup(); process.exit(0); });

push('status', 'praxis tui — type /help for commands, ctrl-c to exit');
render();
void stream();
