#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
UNIT_DIR="${HOME}/.config/systemd/user"
CONF_DIR="${HOME}/.config/g-connect"

systemctl --user disable --now g-connect-hostd.service 2>/dev/null || true
rm -f "$UNIT_DIR/g-connect-hostd.service"
systemctl --user daemon-reload 2>/dev/null || true

rm -f "$BIN_DIR/g-connect-host" "$BIN_DIR/g-connect-worker" "$BIN_DIR/g-connect-auth-helper"

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$CONF_DIR"
  echo "Removed binaries, user service, and host registration ($CONF_DIR)."
else
  echo "Removed binaries and user service. Pass --purge to also remove $CONF_DIR."
fi
