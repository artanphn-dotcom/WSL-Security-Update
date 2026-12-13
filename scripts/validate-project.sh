#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() {
  printf '\n[validate] %s\n' "$*"
}

check_file() {
  local path="$1"
  if [[ ! -f "$path" ]]; then
    echo "Missing required file: $path" >&2
    return 1
  fi
}

check_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Required command not found: $cmd" >&2
    return 1
  fi
}

check_file "$ROOT_DIR/update.sh"
check_file "$ROOT_DIR/run-on-start.sh"
check_file "$ROOT_DIR/wsl-security-report.sh"
check_file "$ROOT_DIR/README.md"
check_cmd bash
check_cmd python3

log "Checking shell syntax..."
bash -n "$ROOT_DIR/update.sh"
bash -n "$ROOT_DIR/run-on-start.sh"

log "Checking Python syntax..."
python3 -m py_compile "$ROOT_DIR/wsl-security-report.sh"

log "Checking CLI help output..."
python3 "$ROOT_DIR/wsl-security-report.sh" --help >/dev/null

log "Checking the documented usage contract..."
grep -q -- "./update.sh                      # APT update+upgrade + run wsl-security-report.sh" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --security-only" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --with-npm" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --with-pip" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --all" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --no-report" "$ROOT_DIR/README.md"
grep -q -- "./update.sh --dry-run" "$ROOT_DIR/README.md"

log "Validation passed."
