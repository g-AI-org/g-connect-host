#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
UNIT_DIR="${HOME}/.config/systemd/user"
SRC_DIR="${1:?Usage: install-user.sh <dir-containing-cross-built-binaries>}"

install -d -m 755 "$BIN_DIR" "$UNIT_DIR"
install -m 755 "$SRC_DIR/g-connect-host" "$BIN_DIR/g-connect-host"
install -m 755 "$SRC_DIR/g-connect-worker" "$BIN_DIR/g-connect-worker"
install -m 755 "$SRC_DIR/g-connect-auth-helper" "$BIN_DIR/g-connect-auth-helper"
install -m 644 "$(dirname "$0")/g-connect-hostd.service" "$UNIT_DIR/g-connect-hostd.service"

if [ ! -f "${HOME}/.config/g-connect/host.json" ]; then
  "$BIN_DIR/g-connect-host" init
fi

systemctl --user daemon-reload
echo "Installed g-connect-host binaries and user service unit."
echo "Enable with: systemctl --user enable --now g-connect-hostd.service"
