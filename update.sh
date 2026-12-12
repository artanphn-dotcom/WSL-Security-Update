#!/usr/bin/env bash
set -euo pipefail

echo "=== 0. Checking for active/stuck dpkg or apt locks ==="
LOCK_FILES=(
  /var/lib/dpkg/lock-frontend
  /var/lib/dpkg/lock
  /var/cache/apt/archives/lock
)

for lock in "${LOCK_FILES[@]}"; do
  if [[ -e "$lock" ]]; then
    pids=""
    if command -v fuser >/dev/null 2>&1; then
      pids=$(fuser "$lock" 2>/dev/null || true)
    elif command -v lsof >/dev/null 2>&1; then
      pids=$(lsof -t "$lock" 2>/dev/null || true)
    fi

    if [[ -n "$pids" ]]; then
      echo "Process(es) holding $lock: $pids"
      for pid in $pids; do
        if [[ "$pid" != "$$" && "$pid" != "$PPID" ]]; then
          ps -fp "$pid" || true
          kill "$pid" 2>/dev/null || true
          sleep 2
          if kill -0 "$pid" 2>/dev/null; then
            echo "Force-killing unresponsive PID $pid"
            kill -9 "$pid" 2>/dev/null || true
          fi
        fi
      done
    fi
  fi
done

sudo dpkg --configure -a || true

echo "=== 1. Moving invalid-extension APT source file out of sources.list.d ==="
BAD_LIST="/etc/apt/sources.list.d/google-cloud-sdk.list.disabled-copilot"
if [[ -e "$BAD_LIST" ]]; then
  sudo mv "$BAD_LIST" /root/
  echo "Moved $BAD_LIST to /root/"
fi

echo "=== 2. Holding Terraform in APT so it will NOT be upgraded ==="
sudo apt-mark hold terraform

echo "=== 3. Updating APT package index ==="
sudo apt-get update

echo "=== 4. Upgrading all Ubuntu APT packages (excluding terraform) ==="
sudo DEBIAN_FRONTEND=noninteractive apt-get -y \
  -o Dpkg::Options::="--force-confdef" \
  -o Dpkg::Options::="--force-confold" \
  upgrade

echo "=== 5. Cleaning up unused APT packages ==="
sudo apt-get -y autoremove

echo "=== 6. Backing up and upgrading non-APT (pip) packages ==="
if command -v python3 >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1; then
  BACKUP_FILE="$HOME/pip-user-backup-$(date +%Y%m%d-%H%M%S).txt"
  python3 -m pip list --user --format=freeze > "$BACKUP_FILE" 2>/dev/null || true
  echo "Saved user pip freeze backup to: $BACKUP_FILE"

  # Safe constraints to avoid major-version breaking surprises while patching security/bugfixes
  CONSTRAINTS=(
    "redis>=5.3.1,<6.0.0"
    "python-dateutil>=2.9.0,<4.0.0"
    "pytest>=8.4.2,<9.0.0"
  )

  PIP_PACKAGES=(
    ansible
    ansible-core
    certifi
    configobj
    cryptography
    dnspython
    filelock
    Flask
    h11
    httpie
    httplib2
    idna
    Jinja2
    Markdown
    oauthlib
    pip
    pyasn1
    Pygments
    PyJWT
    pyOpenSSL
    python-dotenv
    requests
    setuptools
    Twisted
    urllib3
    virtualenv
    Werkzeug
    wheel
    fastapi
    starlette
    uvicorn
    python-multipart
    pydantic
    pydantic_core
    httpx
    httptools
    anyio
    websockets
    lxml
    celery
    kombu
    amqp
    billiard
    vine
  )

  for pkg in "${PIP_PACKAGES[@]}"; do
    # Only attempt pip upgrade if the package exists and is NOT in /usr/lib/python3/dist-packages
    loc=$(python3 -m pip show "$pkg" 2>/dev/null | awk -F': ' '/^Location:/{print $2}' || true)
    if [[ -n "$loc" && "$loc" != *"/usr/lib/python3/dist-packages"* ]]; then
      spec="$pkg"
      case "${pkg,,}" in
        redis) spec="redis>=5.3.1,<6.0.0" ;;
        python-dateutil) spec="python-dateutil>=2.9.0,<4.0.0" ;;
        pytest) spec="pytest>=8.4.2,<9.0.0" ;;
      esac
      echo "Upgrading pip package ($loc): $spec"
      python3 -m pip install --break-system-packages --upgrade "$spec" || echo "Warning: could not upgrade $spec via pip"
    else
      echo "Skipping $pkg (managed by Ubuntu APT or not installed via pip)"
    fi
  done
fi

echo "=== 7. Verifying Terraform hold and version ==="
apt-mark showhold
terraform version || true

echo "=== Done! Re-run wsl-security-report.sh to verify the updated state. ==="
