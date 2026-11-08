# Praxis

Local-first, capability-secured agent runtime. Kernel, transports, tools, control plane.

## Quick start

```bash
npm install
npm run setup              # checks prerequisites, builds fixtures, creates ~/.praxis
npm test                   # 247 tests
npm run typecheck          # 0 errors under full strict

node bin/praxis.mjs init   # asks what the agent may reach; grants nothing by default
node bin/praxis.mjs start
node bin/praxis.mjs doctor
node bin/praxis.mjs ui
```

**Needs a model.** Praxis starts and stays secure without one, but cannot compose
replies:

```bash
ollama serve
ollama pull gpt-oss:20b    # quarantine and planner share one model
# quarantine: reads untrusted text, holds no capability
# planner: holds authority, never sees untrusted text
```

No GPU? A schema-driven stand-in serves the full loop:

```bash
node tests/fixtures/fake-model-server.mjs 8099
# then in your config:  models.backend: llamacpp, baseUrl: http://127.0.0.1:8099
```

**Enabling Telegram** is deliberately two steps, because it widens reach:

```bash
node bin/praxis.mjs secret set telegram.token <bot-token>
# uncomment the telegram block in your config, then:
node bin/praxis.mjs config apply     # shows the diff and asks
```

Requirements: Node 22+, macOS or Linux. Every path in the shipped config is
`~`-relative, so it works unchanged on any machine.

## The one idea

**The language model is an untrusted component.** Everything else follows from
taking that literally rather than as a slogan.

The consequence that shapes the whole design: adding a sixth chat network does
not multiply the attack surface, because every transport funnels into the same
quarantine boundary that already handles hostile email. A channel adapter holds
no capability token. It cannot call a tool, read memory, or spend a budget. It
turns bytes into an `InboundMessage` and back again, and that is all it can do.

## Layers

```
kernel/     core. depends on nothing.
              kernel.ts        THE choke point: every effect passes requestEffect()
              labels.ts        IFC lattice (sensitivity × provenance)
              warden/          macaroon capability tokens, policy, risk scoring
              firewall/        label-based egress control; no model in the path
              handles/         opaque handles; HandleRef has no value field
              planner/         quarantine zone, plan IR, privileged planner
              forge/           WASM manifest verification + host surface
              memory/          bitemporal claims, hash-chained ledger
              session/         main / sub / isolated sessions, durable outbox
              pulse/           cron, heartbeat, wake detection, catch-up
              anvil/           agent → playbook → tool demotion
              saga/            compensators registered before execution

tools/      real host tools. depend on kernel.
              fsjail.ts        symlink-safe path confinement
              fs.ts            reversible reads and writes
              http.ts          SSRF guard: DNS pinning, private-range blocking

channels/   transports. depend on kernel. hold no capability.
              channel.ts       adapter contract, dedupe, rate limiting
              webchat.ts       built-in, SSE, always available
              adapters.ts      telegram, slack, discord, whatsapp, imessage

gateway/    loopback control plane.
              auth.ts          token auth, rebinding guard, device pairing
              config.ts        validated hot reload, staged widening
              server.ts        HTTP routes
              doctor.ts        diagnostics, each with a remedy
              ui.ts            single-file Control UI

runtime/    composition. boots everything in dependency order.
```

## Four invariants, asserted as tests

| | | Where |
|---|---|---|
| **I1** | no ambient authority | `warden/capability.ts` |
| **I2** | monotone taint | `labels.ts`, `kernel.ts:effectiveLabels` |
| **I3** | replayable | `ledger/ledger.ts` |
| **I4** | no self-grant | `anvil/demote.ts`, `warden.ts:delegate` |

`tests/security.test.ts` asserts each directly. Verified by mutation testing:
disabling the tainted→external firewall rule and the undeclared-import check
turned exactly those two tests red and nothing else.

## Security properties worth knowing about

**Gateway.** Loopback bind is enforced at config load, not left to the operator.
`Host` must be a literal loopback address — a loopback bind alone does not stop
DNS rebinding, since a name resolving to 127.0.0.1 reaches the daemon with the
browser treating it as same-origin. Token in a header only; query strings end up
in logs and `Referer`. Failed auth is globally throttled.

**Sessions.** `main` for conversations, `sub` for delegated work, `isolated` for
cron ticks, webhooks, and strangers. A sub-session's grant is a cryptographic
attenuation of its parent and its budget is *transferred*, not granted afresh —
otherwise a fan-out of sub-agents is an unbounded spend. An isolated session
starts from a named baseline in config, so "what can the 3am job do" is answered
by reading one block rather than by tracing whichever session spawned it.

**Delivery.** Durable outbox: at-least-once with idempotency keys, ordered per
session, resumable by seq, bounded by backpressure. Exactly-once to a third-party
chat API is not achievable — the API can apply a write and fail to return — so
the design makes the duplicate harmless rather than pretending it cannot occur.

**Scheduler.** Sleep/wake is detected by comparing wall clock against monotonic
elapsed time. Cron next-fire steps wall-clock fields in the target timezone
rather than doing epoch arithmetic, so a daily 02:30 job stays at 02:30 local
across DST instead of drifting for half the year.

**Filesystem.** A prefix check on the requested path is worthless. The jail
resolves the realpath of the deepest existing ancestor (catching symlinked parent
directories, not just symlinked leaves), applies the deny-list to the *resolved*
path, and opens with `O_NOFOLLOW` so a symlink swapped in after validation fails
the open rather than escaping.

**Network.** DNS is resolved once and the connection is pinned to that address
with the original SNI and Host. Without pinning, a name that passes validation
can resolve to `169.254.169.254` on the second lookup. Every resolved address
must pass, redirects are re-validated from scratch per hop, and the size cap is
enforced while streaming.

**Config.** Narrowing applies live; widening is staged and needs explicit
approval. A file write should not silently hand the agent more authority than it
had a second ago. An invalid edit changes nothing.

## What works, and what does not

**Working, with tests:**

- The full turn loop: quarantine -> planner -> kernel gates -> tool -> quarantine
  summary -> durable outbox.
- Shell execution (`shell.exec` / `shell.inspect`) through the approval gate.
  No shell interpreter: argv only, so `;`, `|` and `$(...)` are inert.
- Scheduled jobs that run real playbooks or prompts in isolated sessions whose
  grant comes from a named baseline, never from a live conversation.
- Telegram end to end, tested against a real TLS server with real credential
  resolution. Slack, Discord and WhatsApp share the same adapter contract; their
  signature verification and normalization are tested, but their wire paths need
  live credentials to exercise.
- Gateway, Control UI, TUI, CLI, config hot-reload, device pairing.

**Not built:**

- **Optic** (browser control / computer use).
- **Atlas** (multi-device CRDT sync).
- **Node tools** (camera, screenshot, clipboard). Config surface exists; the
  executors are not wired.
- **iMessage** reads Apple's private `chat.db` schema and will break on macOS
  updates. It says so in `health()` rather than pretending otherwise.

**Model quality is yours to choose.** A 7B model classifies well enough; the
planner is where a larger one earns its keep. The security boundary does not
depend on which models you pick -- that is the point of making the containment
structural rather than a matter of prompt discipline.

## Layout

```
packages/
  kernel/     core, depends on nothing
  tools/      fs jail, SSRF-guarded http, shell sandbox
  channels/   transports; hold no capability token
  gateway/    loopback control plane
  runtime/    composition: daemon, router, turn loop, model providers
bin/          praxis CLI + TUI
config/       portable example config
policy/       default capability policy
playbooks/    deterministic task definitions
packaging/    systemd, launchd, Dockerfile, installer
tests/        247 tests across 6 suites
```
