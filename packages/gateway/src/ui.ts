/**
 * Control UI: a single self-contained HTML document.
 *
 * No bundler, no framework, no CDN. That is a deliberate constraint for a local
 * control plane: it means the UI cannot make a third-party request, cannot be
 * poisoned by a compromised package, and works offline on a laptop with no
 * network. It is served under a CSP with `default-src 'none'` and `connect-src 'self'`,
 * so even a successful injection into this page has nowhere to send anything.
 */

export function renderControlUi(): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Praxis</title>
<style>
  :root {
    --bg:#0f1115; --panel:#171a21; --line:#252a34; --fg:#e6e9ef; --dim:#8b93a7;
    --accent:#6ea8fe; --ok:#4ade80; --warn:#fbbf24; --fail:#f87171;
    --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, monospace;
  }
  @media (prefers-color-scheme: light) {
    :root { --bg:#f7f8fa; --panel:#fff; --line:#e3e6ec; --fg:#1a1d24; --dim:#5f6675; }
  }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;
         background:var(--bg); color:var(--fg); }
  header { display:flex; align-items:center; gap:12px; padding:10px 16px;
           border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:10; }
  header h1 { font-size:15px; margin:0; font-weight:600; letter-spacing:.02em; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--dim); }
  .dot.ok { background:var(--ok); } .dot.fail { background:var(--fail); }
  nav { margin-left:auto; display:flex; gap:4px; }
  nav button { background:transparent; border:1px solid transparent; color:var(--dim);
               padding:5px 11px; border-radius:6px; cursor:pointer; font-size:13px; }
  nav button:hover { color:var(--fg); background:var(--bg); }
  nav button.active { color:var(--fg); border-color:var(--line); background:var(--bg); }
  main { max-width:1000px; margin:0 auto; padding:16px; }
  .panel { background:var(--panel); border:1px solid var(--line); border-radius:10px;
           padding:14px; margin-bottom:14px; }
  .panel h2 { margin:0 0 10px; font-size:12px; text-transform:uppercase;
              letter-spacing:.09em; color:var(--dim); font-weight:600; }
  .row { display:flex; gap:10px; align-items:baseline; padding:5px 0;
         border-bottom:1px solid var(--line); }
  .row:last-child { border-bottom:0; }
  .row .k { color:var(--dim); min-width:150px; font-size:13px; }
  .row .v { font-family:var(--mono); font-size:12.5px; word-break:break-word; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:10px; }
  .stat { background:var(--bg); border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
  .stat .n { font-size:22px; font-weight:600; font-family:var(--mono); }
  .stat .l { color:var(--dim); font-size:11.5px; text-transform:uppercase; letter-spacing:.06em; }
  #log { height:52vh; overflow-y:auto; background:var(--bg); border:1px solid var(--line);
         border-radius:8px; padding:12px; font-family:var(--mono); font-size:12.5px; }
  .frag { margin-bottom:9px; padding-left:9px; border-left:2px solid var(--line); white-space:pre-wrap; }
  .frag.text,.frag.markdown { border-left-color:var(--accent); }
  .frag.error { border-left-color:var(--fail); color:var(--fail); }
  .frag.tool_call { border-left-color:var(--warn); color:var(--warn); }
  .frag.approval_request { border-left-color:var(--warn); background:rgba(251,191,36,.08);
                           padding:9px; border-radius:0 6px 6px 0; }
  .frag .meta { color:var(--dim); font-size:11px; font-weight:600;
                letter-spacing:.02em; margin-bottom:2px; }
  form { display:flex; gap:8px; margin-top:10px; }
  input[type=text] { flex:1; background:var(--bg); border:1px solid var(--line); color:var(--fg);
                     padding:9px 11px; border-radius:7px; font:inherit; }
  input[type=text]:focus { outline:none; border-color:var(--accent); }
  button.go { background:var(--accent); color:#08101f; border:0; padding:9px 16px;
              border-radius:7px; font-weight:600; cursor:pointer; }
  button.danger { background:transparent; color:var(--fail); border:1px solid var(--fail);
                  padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12.5px; }
  .check { display:flex; gap:9px; padding:7px 0; border-bottom:1px solid var(--line); }
  .check:last-child { border-bottom:0; }
  .check .icon { width:14px; font-weight:700; }
  .check .icon.ok{color:var(--ok)} .check .icon.warn{color:var(--warn)} .check .icon.fail{color:var(--fail)}
  .check .name { min-width:150px; font-family:var(--mono); font-size:12.5px; }
  .check .remedy { color:var(--dim); font-size:12.5px; margin-top:3px; }
  .hidden { display:none; }
  .empty { color:var(--dim); font-style:italic; padding:8px 0; }
  code { background:var(--bg); padding:1px 5px; border-radius:4px; font-size:12px; }
</style>
</head>
<body>
<header>
  <span class="dot" id="conn"></span>
  <h1>Praxis</h1>
  <span style="color:var(--dim);font-size:12.5px" id="sub">connecting…</span>
  <nav>
    <button data-tab="chat" class="active">Chat</button>
    <button data-tab="status">Status</button>
    <button data-tab="doctor">Doctor</button>
    <button data-tab="sessions">Sessions</button>
    <button data-tab="jobs">Jobs</button>
  </nav>
</header>

<main>
  <section id="tab-chat">
    <div class="panel">
      <h2>Conversation</h2>
      <div id="log"></div>
      <form id="composer">
        <input type="text" id="msg" placeholder="Ask Praxis…" autocomplete="off" autofocus>
        <button class="go" type="submit">Send</button>
      </form>
    </div>
  </section>

  <section id="tab-status" class="hidden">
    <div class="panel"><h2>Overview</h2><div class="grid" id="stats"></div></div>
    <div class="panel"><h2>Channels</h2><div id="channels"></div></div>
    <div class="panel">
      <h2>Emergency stop</h2>
      <p style="color:var(--dim);margin:0 0 10px">
        Freezes every effector immediately. Reads continue; nothing can change the world.
      </p>
      <button class="danger" id="panic">Freeze all effectors</button>
    </div>
  </section>

  <section id="tab-doctor" class="hidden">
    <div class="panel"><h2>Diagnostics</h2><div id="checks"></div></div>
  </section>

  <section id="tab-sessions" class="hidden">
    <div class="panel"><h2>Live sessions</h2><div id="sessions"></div></div>
  </section>

  <section id="tab-jobs" class="hidden">
    <div class="panel"><h2>Scheduled jobs</h2><div id="jobs"></div></div>
  </section>
</main>

<script>
(function () {
  'use strict';

  // The token is supplied by the launcher as a fragment (never a query string:
  // those land in logs and Referer headers) and is removed from the URL bar
  // immediately after being read.
  var token = new URLSearchParams(location.hash.slice(1)).get('token') || '';
  if (token) history.replaceState(null, '', location.pathname);

  var lastSeq = 0, sseAbort = null, sseTimer = null, sseBackoffMs = 2000;
  var $ = function (id) { return document.getElementById(id); };

  function api(path, opts) {
    opts = opts || {};
    return fetch(path, {
      method: opts.method || 'GET',
      headers: Object.assign(
        { 'authorization': 'Bearer ' + token },
        opts.body ? { 'content-type': 'application/json' } : {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined
    }).then(function (r) {
      if (!r.ok) return r.json().then(function (e) { throw new Error(e.error || r.status); });
      return r.json();
    });
  }

  // textContent everywhere; nothing from the agent or a channel is ever parsed
  // as HTML. Untrusted content reaching a privileged page is the whole problem
  // this system exists to prevent, and the UI is not an exception.
  // Fragment kind is a wire type (text / markdown / tool_call). It is not
  // the speaker. Assistant prose used to leak as "MARKDOWN" in the log.
  function speakerLabel(kind) {
    if (kind === 'text' || kind === 'markdown') return 'Praxis';
    if (kind === 'error') return 'Error';
    if (kind === 'tool_call') return 'Tool';
    if (kind === 'status') return 'Status';
    if (kind === 'approval_request') return 'Approval';
    return String(kind || '').replace(/_/g, ' ');
  }

  function frag(kind, body, meta) {
    var d = document.createElement('div');
    d.className = 'frag ' + kind;
    if (meta) {
      var m = document.createElement('div');
      m.className = 'meta';
      m.textContent = meta;
      d.appendChild(m);
    }
    var b = document.createElement('div');
    b.textContent = body;
    d.appendChild(b);
    var log = $('log');
    log.appendChild(d);
    log.scrollTop = log.scrollHeight;
  }

  // Native EventSource cannot set Authorization headers, and GET /events
  // requires Bearer like every other API. fetch() can. The wire format is
  // still text/event-stream; we parse it and reconnect with backoff.
  function connect() {
    if (sseTimer) { clearTimeout(sseTimer); sseTimer = null; }
    if (sseAbort) sseAbort.abort();
    var ac = new AbortController();
    sseAbort = ac;

    var headers = {
      'authorization': 'Bearer ' + token,
      'accept': 'text/event-stream'
    };
    // Resume from the last outbox seq so fragments produced while we were
    // down are not lost. Header, not query: EventSource's Last-Event-ID.
    if (lastSeq > 0) headers['last-event-id'] = String(lastSeq);

    fetch('/events', { headers: headers, signal: ac.signal, cache: 'no-store' })
      .then(function (r) {
        if (!r.ok) throw new Error('sse ' + r.status);
        if (!r.body) throw new Error('sse empty');
        $('conn').className = 'dot ok';
        $('sub').textContent = 'connected';
        sseBackoffMs = 2000;
        return consumeSse(r.body);
      })
      .then(function () { throw new Error('sse closed'); })
      .catch(function () {
        if (ac.signal.aborted) return;
        $('conn').className = 'dot fail';
        $('sub').textContent = 'reconnecting…';
        sseTimer = setTimeout(connect, sseBackoffMs);
        sseBackoffMs = Math.min(sseBackoffMs * 2, 16000);
      });
  }

  function consumeSse(body) {
    var reader = body.getReader();
    var dec = new TextDecoder();
    var buf = '';
    function pump() {
      return reader.read().then(function (chunk) {
        if (chunk.done) return;
        buf += dec.decode(chunk.value, { stream: true });
        var sep;
        while ((sep = buf.indexOf('\\n\\n')) >= 0) {
          var block = buf.slice(0, sep).replace(/\\r/g, '');
          buf = buf.slice(sep + 2);
          dispatchSse(block);
        }
        return pump();
      });
    }
    return pump();
  }

  function dispatchSse(block) {
    if (!block || block.charAt(0) === ':') return;
    var ev = '', data = '', id = '';
    var lines = block.split('\\n');
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line.indexOf('event:') === 0) ev = line.slice(6).trim();
      else if (line.indexOf('data:') === 0) data = line.slice(5).trim();
      else if (line.indexOf('id:') === 0) id = line.slice(3).trim();
    }
    if (id) {
      var n = Number(id);
      if (isFinite(n)) lastSeq = Math.max(lastSeq, n);
    }
    if (!data) return;
    try {
      if (ev === 'fragment') {
        var f = JSON.parse(data);
        lastSeq = Math.max(lastSeq, f.seq);
        frag(f.kind, f.body, speakerLabel(f.kind));
      } else if (ev === 'presence') {
        $('sub').textContent = JSON.parse(data).state === 'typing' ? 'thinking…' : 'connected';
      }
    } catch (e) { /* malformed event; keep the stream */ }
  }

  $('composer').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var input = $('msg');
    var text = input.value.trim();
    if (!text) return;
    frag('text', text, 'You');
    input.value = '';
    api('/chat', { method: 'POST', body: { text: text } })
      .catch(function (e) { frag('error', String(e.message), 'send failed'); });
  });

  function row(k, v) {
    return '<div class="row"><span class="k"></span><span class="v"></span></div>';
  }
  function addRow(parent, k, v) {
    var d = document.createElement('div'); d.className = 'row';
    var a = document.createElement('span'); a.className = 'k'; a.textContent = k;
    var b = document.createElement('span'); b.className = 'v'; b.textContent = v;
    d.appendChild(a); d.appendChild(b); parent.appendChild(d);
  }
  void row;

  function refreshStatus() {
    api('/status').then(function (s) {
      var g = $('stats'); g.textContent = '';
      var stats = [
        ['sessions', s.sessions != null ? s.sessions : 0],
        ['queued', s.outbox && s.outbox.pending != null ? s.outbox.pending : 0],
        ['jobs', s.scheduler && s.scheduler.jobs != null ? s.scheduler.jobs : 0],
        ['ledger', s.ledgerSeq != null ? s.ledgerSeq : 0],
        ['spent today', '$' + Number((s.scheduler && s.scheduler.spentTodayUsd) || 0).toFixed(2)],
        ['uptime', Math.round((s.uptimeMs || 0) / 60000) + 'm']
      ];
      stats.forEach(function (p) {
        var d = document.createElement('div'); d.className = 'stat';
        var n = document.createElement('div'); n.className = 'n'; n.textContent = String(p[1]);
        var l = document.createElement('div'); l.className = 'l'; l.textContent = p[0];
        d.appendChild(n); d.appendChild(l); g.appendChild(d);
      });
    }).catch(function () {});

    api('/channels').then(function (r) {
      var c = $('channels'); c.textContent = '';
      if (!r.channels.length) { c.innerHTML = '<div class="empty">none configured</div>'; return; }
      r.channels.forEach(function (ch) {
        addRow(c, ch.id + ' (' + ch.kind + ')', (ch.ok ? '\\u2713 ' : '\\u2717 ') + ch.detail);
      });
    }).catch(function () {});
  }

  function refreshDoctor() {
    api('/doctor').then(function (r) {
      var c = $('checks'); c.textContent = '';
      r.checks.forEach(function (chk) {
        var d = document.createElement('div'); d.className = 'check';
        var i = document.createElement('span'); i.className = 'icon ' + chk.status;
        i.textContent = chk.status === 'ok' ? '\\u2713' : chk.status === 'warn' ? '!' : '\\u2717';
        var wrap = document.createElement('div');
        var n = document.createElement('div');
        var nm = document.createElement('span'); nm.className = 'name'; nm.textContent = chk.name;
        var dt = document.createElement('span'); dt.textContent = ' ' + chk.detail;
        n.appendChild(nm); n.appendChild(dt); wrap.appendChild(n);
        if (chk.remedy) {
          var rm = document.createElement('div'); rm.className = 'remedy'; rm.textContent = chk.remedy;
          wrap.appendChild(rm);
        }
        d.appendChild(i); d.appendChild(wrap); c.appendChild(d);
      });
    }).catch(function () {});
  }

  function refreshSessions() {
    api('/sessions').then(function (r) {
      var c = $('sessions'); c.textContent = '';
      if (!r.sessions.length) { c.innerHTML = '<div class="empty">no live sessions</div>'; return; }
      r.sessions.forEach(function (s) {
        addRow(c, s.kind + ' ' + s.id,
          s.title + ' — $' + Number(s.spent.usd).toFixed(3) + '/' + s.budget.usd +
          ', ' + s.spent.toolCalls + '/' + s.budget.toolCalls + ' calls');
      });
    }).catch(function () {});
  }

  function refreshJobs() {
    api('/jobs').then(function (r) {
      var c = $('jobs'); c.textContent = '';
      if (!r.jobs.length) { c.innerHTML = '<div class="empty">no jobs scheduled</div>'; return; }
      r.jobs.forEach(function (j) {
        addRow(c, j.name, j.cron + '  next: ' + (j.next || 'never') + (j.enabled ? '' : '  [disabled]'));
      });
    }).catch(function () {});
  }

  $('panic').addEventListener('click', function () {
    if (!confirm('Freeze every effector? Running work stops immediately.')) return;
    api('/panic', { method: 'POST', body: { reason: 'control UI' } })
      .then(function () { frag('error', 'All effectors frozen.', 'system'); })
      .catch(function (e) { frag('error', String(e.message), 'panic failed'); });
  });

  var refreshers = { status: refreshStatus, doctor: refreshDoctor,
                     sessions: refreshSessions, jobs: refreshJobs };

  Array.prototype.forEach.call(document.querySelectorAll('nav button'), function (b) {
    b.addEventListener('click', function () {
      Array.prototype.forEach.call(document.querySelectorAll('nav button'), function (x) {
        x.classList.remove('active');
      });
      b.classList.add('active');
      ['chat', 'status', 'doctor', 'sessions', 'jobs'].forEach(function (t) {
        $('tab-' + t).classList.toggle('hidden', t !== b.dataset.tab);
      });
      if (refreshers[b.dataset.tab]) refreshers[b.dataset.tab]();
    });
  });

  connect();
  refreshStatus();
  setInterval(refreshStatus, 10000);
})();
</script>
</body>
</html>`;
}
