#!/usr/bin/env bash
# Runs at WSL start (cron @reboot): update first, then generate the security report.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="$SCRIPT_DIR"
LOG="$DIR/run-on-start.log"
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

exec 9>/tmp/wsl-sec-report.lock
flock -n 9 || exit 0

exec >>"$LOG" 2>&1
echo "=== $(date -Is) WSL start run ==="

# Wait for network (up to ~2 minutes)
for _ in $(seq 1 24); do
  curl -fsS -m 5 -o /dev/null https://api.osv.dev/ && break
  sleep 5
done

if ! sudo -n true 2>/dev/null; then
  echo "ERROR: passwordless sudo is not configured (see README); aborting."
  exit 1
fi

if [[ ! -f "$DIR/update.sh" ]]; then
  echo "ERROR: update.sh not found at $DIR/update.sh; aborting."
  exit 1
fi

if [[ ! -f "$DIR/wsl-security-report.sh" ]]; then
  echo "ERROR: wsl-security-report.sh not found at $DIR/wsl-security-report.sh; aborting."
  exit 1
fi

/bin/bash "$DIR/update.sh" || echo "update.sh exited with $?"
/usr/bin/python3 "$DIR/wsl-security-report.sh" || echo "report exited with $?"
echo "=== $(date -Is) done ==="
