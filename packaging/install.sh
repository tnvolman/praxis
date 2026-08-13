#!/usr/bin/env bash
# Praxis installer.
#
# Refuses to run as root, refuses to guess, and prints what it did. An installer
# for something that will hold your credentials should be boring and legible.
set -euo pipefail

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; DIM=$'\033[2m'; BLD=$'\033[1m'; RST=$'\033[0m'
say()  { printf '  %s\n' "$*"; }
ok()   { printf '  %s✓%s %s\n' "$GRN" "$RST" "$*"; }
warn() { printf '  %s!%s %s\n' "$YEL" "$RST" "$*"; }
die()  { printf '  %s✗%s %s\n' "$RED" "$RST" "$*" >&2; exit 1; }

printf '\n%sPraxis installer%s\n\n' "$BLD" "$RST"

# Running the agent as root would give every prompt injection root. Refuse.
[ "$(id -u)" -eq 0 ] && die "do not install as root — praxis runs as your user, with your authority"

command -v node >/dev/null 2>&1 || die "node is not installed — Praxis needs Node 22+ (https://nodejs.org)"
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[ "$NODE_MAJOR" -ge 22 ] || die "node $(node -v) is too old; Praxis needs 22+"
ok "node $(node -v)"

PREFIX="${PREFIX:-$HOME/.local}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

say "installing from ${DIM}${SRC}${RST}"
(cd "$SRC" && npm install --omit=dev --loglevel=error) || die "npm install failed"
ok "dependencies installed"

mkdir -p "$PREFIX/bin"
ln -sf "$SRC/bin/praxis.mjs" "$PREFIX/bin/praxis"
chmod +x "$SRC/bin/praxis.mjs" "$SRC/bin/praxis-tui.mjs"
ok "linked $PREFIX/bin/praxis"

mkdir -p "$HOME/.praxis"; chmod 700 "$HOME/.praxis"
ok "created ~/.praxis (mode 700)"

case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *) warn "$PREFIX/bin is not on your PATH — add:"
     say  "  ${DIM}export PATH=\"$PREFIX/bin:\$PATH\"${RST}" ;;
esac

# Service installation is offered, never done silently: something that starts at
# boot and holds your credentials is a decision, not a default.
printf '\n'
case "$(uname -s)" in
  Linux)
    if command -v systemctl >/dev/null 2>&1; then
      say "To start at login:"
      say "  ${DIM}mkdir -p ~/.config/systemd/user${RST}"
      say "  ${DIM}cp $SRC/packaging/praxis.service ~/.config/systemd/user/${RST}"
      say "  ${DIM}systemctl --user daemon-reload && systemctl --user enable --now praxis${RST}"
    fi ;;
  Darwin)
    say "To start at login:"
    say "  ${DIM}cp $SRC/packaging/com.praxis.daemon.plist ~/Library/LaunchAgents/${RST}"
    say "  ${DIM}launchctl load -w ~/Library/LaunchAgents/com.praxis.daemon.plist${RST}" ;;
esac

printf '\n%sNext:%s\n' "$BLD" "$RST"
say "praxis init      ${DIM}# choose what the agent may reach${RST}"
say "praxis start"
say "praxis doctor"
printf '\n'
