#!/usr/bin/env bash
# Smoke test en navegador real. Requiere Node + Playwright con Chromium:
#   npm i -g playwright && npx playwright install chromium
# (o apunta PLAYWRIGHT_MODULE a un node_modules/playwright ya instalado)
# Levanta un server TEMPORAL en 127.0.0.1:8799 con una password efimera (vive en
# memoria, NO toca ~/.obsidian/auth.json) y lo apaga al terminar.
set -u
cd "$(dirname "$0")/../.."
PY="${PYTHON:-.venv/bin/python}"
PORT="${OBS_PORT:-8799}"

if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  echo "puerto $PORT ocupado"
  exit 2
fi

OBSIDIAN_PASSWORD=e2e-smoke OBSIDIAN_PORT="$PORT" "$PY" obsidian_web.py >/tmp/obsidian-e2e.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null' EXIT

for _ in $(seq 1 40); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then break; fi
  sleep 0.5
done

OBS_URL="http://127.0.0.1:$PORT" OBS_PASS=e2e-smoke node tools/e2e/smoke.js
