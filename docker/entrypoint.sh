#!/usr/bin/env sh
set -eu

mkdir -p \
  /app/product_files/sub2api \
  /app/product_files/cpa \
  /app/product_files/session \
  /app/logs/http_register/state \
  /app/logs/http_register/trace \
  /app/logs/http_register/result \
  /app/debug_screenshots

export PORT="${PORT:-3000}"
export HEADFUL="${HEADFUL:-0}"
export CHROMIUM_CHANNEL="${CHROMIUM_CHANNEL:-}"
export PYTHON="${PYTHON:-/opt/pplus-venv/bin/python}"
export PYTHONUTF8="${PYTHONUTF8:-1}"
export PYTHONIOENCODING="${PYTHONIOENCODING:-utf-8}"
export LANG="${LANG:-C.UTF-8}"
export HTTP_REGISTER_TOOL_ROOT="${HTTP_REGISTER_TOOL_ROOT:-/opt/http_auth_tool}"

if [ "${REGISTRATION_MODE:-browser}" = "http" ] && [ ! -d "${HTTP_REGISTER_TOOL_ROOT}/_toolcore" ]; then
  echo "[docker] REGISTRATION_MODE=http, but ${HTTP_REGISTER_TOOL_ROOT}/_toolcore was not found." >&2
  echo "[docker] Mount the HTTP register tool to /opt/http_auth_tool or set HTTP_REGISTER_TOOL_ROOT." >&2
fi

if [ "${WAIT_FOR_DB:-1}" != "0" ] && [ -n "${DB_HOST:-}" ]; then
  node /app/docker/wait-for-tcp.js "${DB_HOST}" "${DB_PORT:-3306}" "${WAIT_FOR_DB_TIMEOUT:-120}"
fi

exec "$@"
