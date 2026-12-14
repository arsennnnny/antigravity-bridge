#!/usr/bin/env bash
set -euo pipefail

# Antigravity Bridge — Linux / macOS Installer
# Usage:
#   ./scripts/install-linux.sh
#   BRIDGE_ALLOWED_ORIGINS="https://your-user.github.io" BRIDGE_PORT=8787 ./scripts/install-linux.sh

ALLOWED_ORIGIN="${BRIDGE_ALLOWED_ORIGINS:-https://arsennnnny.github.io}"
PORT="${BRIDGE_PORT:-8787}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
AUTH_FILE="$HOME/.config/antigravity-bridge/auth.json"

echo ""
echo "=== Antigravity Bridge — Linux / macOS Setup ==="

if ! command -v node >/dev/null 2>&1; then
  echo "Ошибка: Node.js не найден. Установите Node.js 22+." >&2
  exit 1
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [[ "$NODE_MAJOR" -lt 22 ]]; then
  echo "Ошибка: требуется Node.js >= 22 (сейчас $(node -v))." >&2
  exit 1
fi
echo "[OK] Node.js $(node -v) ($(command -v node))"

cd "$REPO_ROOT"

if [[ ! -f "$AUTH_FILE" ]]; then
  echo ""
  echo "Запускаю мастер настройки логина, пароля и Google Authenticator..."
  node "$REPO_ROOT/server/setup.mjs"
else
  echo "[OK] Найден существующий $AUTH_FILE"
fi

BRIDGE_ALLOWED_ORIGINS="$ALLOWED_ORIGIN" BRIDGE_PORT="$PORT" node "$REPO_ROOT/server/register-sidecar.mjs"

echo ""
echo "=== Следующие шаги ==="
echo "1. Перезапустите Antigravity 2 (sidecar поднимется автоматически на http://127.0.0.1:$PORT)."
echo "2. Включите постоянный HTTPS через Tailscale Funnel:"
echo "   sudo tailscale up"
echo "   sudo tailscale funnel --bg --https=443 http://127.0.0.1:$PORT"
echo "   tailscale funnel status"
echo "3. Откройте $ALLOWED_ORIGIN/antigravity-bridge/ на телефоне и войдите."
