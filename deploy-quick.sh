#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.deploy.yml}"
ENV_FILE="${ENV_FILE:-.env.docker}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required but was not found in PATH." >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "docker compose is required but is not available." >&2
  exit 1
fi

if [ ! -f "$ENV_FILE" ]; then
  echo "$ENV_FILE is missing. Copy .env.docker.example to .env.docker first." >&2
  exit 1
fi

get_env_value() {
  local key="$1"
  local line
  line="$(grep -E "^${key}=" "$ENV_FILE" | tail -1 || true)"
  line="${line#*=}"
  line="${line%\"}"
  line="${line#\"}"
  line="${line%\'}"
  line="${line#\'}"
  printf '%s' "$line"
}

set_env_value() {
  local key="$1"
  local value="$2"
  local tmp
  tmp="$(mktemp)"
  if grep -Eq "^${key}=" "$ENV_FILE"; then
    awk -v key="$key" -v value="$value" '
      BEGIN { done = 0 }
      $0 ~ "^" key "=" {
        if (!done) {
          print key "=" value
          done = 1
        }
        next
      }
      { print }
      END {
        if (!done) {
          print key "=" value
        }
      }
    ' "$ENV_FILE" > "$tmp"
  else
    cp "$ENV_FILE" "$tmp"
    printf '\n%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  mv "$tmp" "$ENV_FILE"
  chmod 600 "$ENV_FILE" 2>/dev/null || true
}

random_token() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

is_placeholder_token() {
  local value="$1"
  [ -z "$value" ] \
    || [ "$value" = "paste_your_github_pat_here" ] \
    || [ "$value" = "your_github_username" ] \
    || [ "$value" = "change_me" ]
}

PPLUS_DEPLOY_HOST_DIR="${PPLUS_DEPLOY_HOST_DIR:-$(pwd)}"
export PPLUS_DEPLOY_HOST_DIR

UPDATER_TOKEN="$(get_env_value PPLUS_UPDATER_TOKEN)"
if [ -z "$UPDATER_TOKEN" ] || [ "$UPDATER_TOKEN" = "change_me_updater_token" ]; then
  UPDATER_TOKEN="$(random_token)"
  set_env_value PPLUS_UPDATER_TOKEN "$UPDATER_TOKEN"
fi
export PPLUS_UPDATER_TOKEN="$UPDATER_TOKEN"

IMAGE_REPOSITORY="$(get_env_value PPLUS_IMAGE_REPOSITORY)"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-ghcr.io/yf9436/pplus-project}"
DEPLOY_USERNAME="$(get_env_value PPLUS_DEPLOY_USERNAME)"
DEPLOY_TOKEN="$(get_env_value PPLUS_DEPLOY_TOKEN)"

if [[ "$IMAGE_REPOSITORY" == ghcr.io/* ]]; then
  if is_placeholder_token "$DEPLOY_USERNAME"; then
    echo "PPLUS_DEPLOY_USERNAME is missing. Put your GitHub username in $ENV_FILE." >&2
    exit 1
  fi
  if is_placeholder_token "$DEPLOY_TOKEN"; then
    echo "PPLUS_DEPLOY_TOKEN is missing. Put your GitHub personal access token in $ENV_FILE." >&2
    exit 1
  fi
  printf '%s' "$DEPLOY_TOKEN" | docker login ghcr.io -u "$DEPLOY_USERNAME" --password-stdin >/dev/null
fi

docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config --quiet
if grep -Eq '^[[:space:]]+build:' "$COMPOSE_FILE"; then
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d --build
else
  docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d
fi

APP_PORT="$(get_env_value APP_PORT)"
APP_PORT="${APP_PORT:-3000}"

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${APP_PORT}/healthz" >/dev/null 2>&1; then
    echo "PPlus is running: http://127.0.0.1:${APP_PORT}/admin"
    docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" ps
    exit 0
  fi
  sleep 2
done

echo "PPlus did not become healthy in time. Recent app logs:" >&2
docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" logs --tail=120 app >&2
exit 1
