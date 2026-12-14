#!/usr/bin/env bash
set -euo pipefail

# -----------------------------------------------------------------------------
# Companion updater for wsl-security-report.sh (Ubuntu / WSL2)
# Usage:
#   ./update.sh                      # APT update+upgrade + run wsl-security-report.sh
#   ./update.sh --security-only      # Only upgrade *-security / ESM APT candidates
#   ./update.sh --with-npm           # Also update global npm packages
#   ./update.sh --with-pip           # Also upgrade targeted PyPI packages via pip
#   ./update.sh --all                # APT + npm + selected pip + report
#   ./update.sh --no-report          # Skip running wsl-security-report.sh
#   ./update.sh --dry-run            # Preview APT upgrades without changing anything
# -----------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCANNER_PATH="${SCANNER_PATH:-$SCRIPT_DIR/wsl-security-report.sh}"

DO_APT=true
DO_PIP=false
DO_NPM=false
DO_REPORT=true
SECURITY_ONLY=false
DRY_RUN=false
SCANNER_EXTRA_ARGS=()

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool not found: $tool" >&2
    exit 1
  fi
}

preflight_checks() {
  require_tool bash
  require_tool python3

  if [[ ! -f "$SCANNER_PATH" ]]; then
    echo "ERROR: scanner not found at $SCANNER_PATH" >&2
    exit 1
  fi

  if [[ "${EUID}" -eq 0 ]]; then
    SUDO=""
  else
    SUDO="sudo"
    if ! "$SUDO" -n true 2>/dev/null; then
      echo "ERROR: passwordless sudo is required for package operations. Run 'sudo -v' once and retry." >&2
      exit 1
    fi
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-pip)       DO_PIP=true ;;
    --with-npm|--npm) DO_NPM=true ;;
    --all)            DO_APT=true; DO_PIP=true; DO_NPM=true ;;
    --no-report)      DO_REPORT=false ;;
    --security-only)  SECURITY_ONLY=true ;;
    --dry-run)        DRY_RUN=true ;;
    --skip-system-pip) SCANNER_EXTRA_ARGS+=("--skip-system-pip") ;;
    --scanner)
      shift
      [[ $# -gt 0 ]] || { echo "Missing path for --scanner" >&2; exit 1; }
      SCANNER_PATH="$1"
      ;;
    -h|--help)
      sed -n '3,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
  shift
done

preflight_checks

log() {
  printf "\n[%s] %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

if [[ "$DO_APT" == true ]]; then
  log "Refreshing APT package lists..."
  $SUDO apt-get update

  if [[ "$DRY_RUN" == true ]]; then
    log "Dry run: upgradable APT packages:"
    apt list --upgradable 2>/dev/null || true
  elif [[ "$SECURITY_ONLY" == true ]]; then
    log "Upgrading security-pocket / ESM APT packages..."
    UPG_PKGS=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR>1 {print $1}')
    if [[ -n "$UPG_PKGS" ]]; then
      # shellcheck disable=SC2086
      SEC_PKGS=$(apt-cache policy $UPG_PKGS 2>/dev/null | awk '
        /^[^[:space:]].*:$/ { pkg=$1; sub(/:$/, "", pkg) }
        /^[[:space:]]*\*\*\*/ { ver=$2 }
        ver != "" && index($0, ver) && ($0 ~ /-security/ || $0 ~ /UbuntuESM/ || $0 ~ /esm\.ubuntu\.com/) {
          print pkg; ver=""
        }
      ' | sort -u)
    else
      SEC_PKGS=""
    fi

    if [[ -n "$SEC_PKGS" ]]; then
      # shellcheck disable=SC2086
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade $SEC_PKGS
    else
      log "No security-pocket APT upgrades found."
    fi
  else
    log "Upgrading all available APT packages..."
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get autoremove -y
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get autoclean -y
  fi
fi

if [[ "$DO_NPM" == true && "$DRY_RUN" == false ]]; then
  if command -v npm >/dev/null 2>&1; then
    log "Updating global npm packages..."
    npm -g outdated || true
    npm -g update || echo "Warning: npm -g update had errors." >&2
  else
    log "npm not found; skipping."
  fi
fi

if [[ "$DO_PIP" == true && "$DRY_RUN" == false ]]; then
  if command -v python3 >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1; then
    log "Checking outdated Python packages..."
    python3 -m pip list --outdated --break-system-packages || true
    PIP_TARGETS=(pip setuptools wheel certifi urllib3 requests)
    python3 -m pip install --upgrade --break-system-packages "${PIP_TARGETS[@]}" || {
      echo "Warning: some pip upgrades were skipped or blocked." >&2
    }
  else
    log "pip not available; skipping."
  fi
fi

if [[ "$DO_REPORT" == true && "$DRY_RUN" == false ]]; then
  if [[ -f "$SCANNER_PATH" ]]; then
    log "Generating updated HTML report via $SCANNER_PATH..."
    if [[ ${#SCANNER_EXTRA_ARGS[@]} -gt 0 ]]; then
      python3 "$SCANNER_PATH" --no-patch "${SCANNER_EXTRA_ARGS[@]}"
    else
      python3 "$SCANNER_PATH" --no-patch
    fi
  else
    log "Scanner not found at $SCANNER_PATH; skipping report generation."
  fi
fi

log "Done."
