# Praxis

Local-first, capability-secured agent runtime.

Praxis is the operator CLI and the local runtime behind it. Each command reads state or performs an explicit administrative act. Widening what the agent can reach prints the change and asks first. Interactive setup asks before it grants filesystem access, outbound HTTPS, or remote models, and it leaves the shell disabled.

The tree is a kernel (`packages/kernel`), host tools (`packages/tools`), channel transports (`packages/channels`), a loopback control plane (`packages/gateway`), and the daemon that boots them (`packages/runtime`).

Author: [Michael McClanahan](https://github.com/tnvolman) (@tnvolman)

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Requirements

Node.js 22 or newer (`.nvmrc`, the `engines` field in `package.json`, and the check in `scripts/setup.mjs`).

`config/praxis.yaml` uses `~`-relative paths so the same file works on macOS and Linux.

## Setup

From a clone:

```bash
npm install
npm run setup
node bin/praxis.mjs init
```

`npm run setup` checks the Node version, checks that dependencies and `better-sqlite3` load, builds WASM fixtures when `wabt` is installed, and creates `~/.praxis` (mode 700) and `~/praxis-workspace`. Starting the daemon and choosing what the agent may reach happen in the steps below.

`init` writes `~/.praxis/praxis.yaml` (mode 600). Another path can be selected with `--config` or `PRAXIS_CONFIG`. An existing file stays in place unless you pass `--force`. The checked-in example is `config/praxis.yaml`, which `npm run dev` loads.

Composing replies needs a model server. `init` and `config/praxis.yaml` both default to Ollama, with `models.quarantine` and `models.planner` set to `gpt-oss:20b`:

```bash
ollama serve
ollama pull gpt-oss:20b
```

When no local model server is reachable, `scripts/setup.mjs` points at the in-repo stand-in:

```bash
node tests/fixtures/fake-model-server.mjs 8099
```

Point the config at it with `models.backend: llamacpp` and `baseUrl: http://127.0.0.1:8099`.

## Usage

```bash
node bin/praxis.mjs start
node bin/praxis.mjs doctor
node bin/praxis.mjs ui
```

`start` detaches and appends to `~/.praxis/daemon.log`. `--foreground` keeps the process in the terminal. `npm start`, `npm run doctor`, and `npm run tui` call the same CLI. `node bin/praxis.mjs` with no arguments prints help. After `npm install`, the package `bin` entry `praxis` is `bin/praxis.mjs`.

| Command | Purpose |
| --- | --- |
| `init` | Interactive setup |
| `start [--foreground]` | Start the daemon |
| `stop` | Stop the daemon |
| `doctor` | Diagnose problems and print a remedy for each check |
| `ui` | Open the Control UI |
| `chat [message]` | Send one message, or run interactively when no message is given |
| `tui` | Full terminal interface |
| `status` | Kernel, channels, sessions, scheduler |
| `sessions` | Live sessions and budgets |
| `log [--kind K] [-n N]` | Tail the trajectory ledger |
| `denials [-n N]` | Show refusals and the reason for each |
| `verify [--from SEQ]` | Recompute the ledger hash chain |
| `rungs` | Show the agent, playbook, and tool ladder |
| `candidates` | List Anvil demotion candidates |
| `config show` / `config diff` / `config apply` | Inspect config, show a staged change, or apply it |
| `secret set <ref> [value]` | Store a credential |
| `secret list` | List credential names |
| `channels` | Adapter health |
| `models` | Model backend reachability |
| `channel add <kind>` | Guided setup for `telegram`, `slack`, `discord`, `whatsapp`, or `imessage` |
| `jobs` | Scheduled jobs and next fire times |
| `job run <id>` / `job enable <id>` / `job disable <id>` | Run or toggle one job |
| `skill new <name>` | Scaffold a Rust WASM skill |
| `skill build <path>` | Compile to `wasm32-unknown-unknown` |
| `skill verify <path>` | Static import check against the manifest |
| `skill install <path>` | Verify, show permissions, then install |
| `pair` | Mint a pairing code |
| `devices` | List paired devices |
| `revoke <deviceId>` | Revoke a device |
| `panic [reason]` | Freeze every effector |
| `resume` | Unfreeze |

Telegram stays commented out in `config/praxis.yaml` until a credential is stored and the config is applied. Adding a channel is staged because it widens reach:

```bash
node bin/praxis.mjs secret set telegram.token <bot-token>
node bin/praxis.mjs config apply
```

`secret list` prints names. On macOS, `secret set` uses the login keychain. On other platforms it writes `~/.praxis/secrets.json` with mode 600.

## Checks

```bash
npm test
npm run typecheck
```

`npm test` builds the WASM fixtures and runs Vitest. `npm run typecheck` is `tsc --noEmit` with the strict options in `tsconfig.json`.
