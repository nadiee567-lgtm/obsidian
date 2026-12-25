#!/usr/bin/env bash
# Smoke test en navegador real. Requiere Node + Playwright con Chromium:
#   npm i -g playwright && npx playwright install chromium
# (o apunta PLAYWRIGHT_MODULE a un node_modules/playwright ya instalado)
# Levanta un server TEMPORAL por parte (4 en paralelo, desde 127.0.0.1:8799) con una password efimera (vive en
# memoria, NO toca ~/.obsidian/auth.json) y los apaga al terminar.
set -u
cd "$(dirname "$0")/../.."
PY="${PYTHON:-.venv/bin/python}"
PORT="${OBS_PORT:-8799}"

TMP="$(mktemp -d)"
trap 'kill $(cat "$TMP"/*.pid) 2>/dev/null; rm -rf "$TMP"' EXIT
libre() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

parte() {   # nombre puerto
  libre "$2" || { echo "puerto $2 ocupado"; return 2; }
  OBSIDIAN_PASSWORD=e2e-smoke OBSIDIAN_PORT="$2" "$PY" obsidian_web.py >"/tmp/obsidian-e2e-$1.log" 2>&1 &
  echo $! >"$TMP/$1.pid"
  for _ in $(seq 1 80); do libre "$2" || break; sleep 0.25; done
  OBS_PARTE="$1" OBS_URL="http://127.0.0.1:$2" OBS_PASS=e2e-smoke node tools/e2e/smoke.js
}

n=0; pids=()
for x in paneles grafo recon mapa; do parte "$x" $((PORT + n)) >"$TMP/$x.out" 2>&1 & pids+=($!); n=$((n + 1)); done
rc=0
for p in "${pids[@]}"; do wait "$p" || rc=1; done
cat "$TMP"/*.out
exit $rc
