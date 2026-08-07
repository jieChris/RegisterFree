#!/usr/bin/env bash
set -euo pipefail

# PPlus AI one-click source deployment script.
# Default: clone/build from GitHub source with docker-compose.yml.

REPO_URL="${PPLUS_REPO_URL:-https://github.com/jieChris/FreeAccSign.git}"
BRANCH="${PPLUS_BRANCH:-main}"
INSTALL_DIR="${PPLUS_INSTALL_DIR:-/opt/pplus}"
COMPOSE_FILE="${PPLUS_COMPOSE_FILE:-docker-compose.yml}"
ENV_FILE="${PPLUS_ENV_FILE:-.env.docker}"
AUTO_INSTALL_DOCKER="${PPLUS_AUTO_INSTALL_DOCKER:-1}"
FORCE_RESET="${PPLUS_FORCE_RESET:-0}"
APP_URL_HOST="${PPLUS_APP_URL_HOST:-127.0.0.1}"

log() { printf '[pplus-ai-deploy] %s\n' "$*"; }
err() { printf '[pplus-ai-deploy] ERROR: %s\n' "$*" >&2; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

run_as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif have_cmd sudo; then
    sudo "$@"
  else
    err "需要 root 或 sudo 执行：$*"
    exit 1
  fi
}

ensure_base_tools() {
  local missing=0
  for cmd in git curl openssl; do
    have_cmd "$cmd" || missing=1
  done
  if [ "$missing" -eq 0 ]; then
    return 0
  fi
  if have_cmd apt-get; then
    log "安装基础工具 git/curl/openssl..."
    run_as_root apt-get update -y
    run_as_root apt-get install -y git curl ca-certificates openssl
  else
    err "缺少 git/curl/openssl，且当前系统不是 apt-get 环境。请先安装这些工具。"
    exit 1
  fi
}


docker_compose() {
  if docker info >/dev/null 2>&1; then
    docker compose "$@"
  elif have_cmd sudo && sudo docker info >/dev/null 2>&1; then
    sudo docker compose "$@"
  else
    docker compose "$@"
  fi
}

ensure_docker() {
  if have_cmd docker && docker compose version >/dev/null 2>&1; then
    return 0
  fi
  if [ "$AUTO_INSTALL_DOCKER" != "1" ]; then
    err "缺少 Docker 或 docker compose plugin。"
    exit 1
  fi
  if ! have_cmd curl; then
    err "缺少 curl，无法自动安装 Docker。"
    exit 1
  fi
  log "安装 Docker Engine 和 compose plugin..."
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  run_as_root sh /tmp/get-docker.sh
  rm -f /tmp/get-docker.sh
  if ! docker compose version >/dev/null 2>&1; then
    err "Docker 安装后仍无法使用 docker compose。"
    exit 1
  fi
}

random_hex() {
  local bytes="${1:-24}"
  openssl rand -hex "$bytes"
}

get_env_value() {
  local key="$1" file="$2" line value
  line="$(grep -E "^${key}=" "$file" | tail -1 || true)"
  value="${line#*=}"
  value="${value%\"}"; value="${value#\"}"
  value="${value%\'}"; value="${value#\'}"
  printf '%s' "$value"
}

set_env_value() {
  local key="$1" value="$2" file="$3" tmp
  tmp="$(mktemp)"
  if grep -Eq "^${key}=" "$file"; then
    awk -v key="$key" -v value="$value" '
      BEGIN { done = 0 }
      $0 ~ "^" key "=" {
        if (!done) { print key "=" value; done = 1 }
        next
      }
      { print }
      END { if (!done) print key "=" value }
    ' "$file" > "$tmp"
  else
    cp "$file" "$tmp"
    printf '\n%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  mv "$tmp" "$file"
  chmod 600 "$file" 2>/dev/null || true
}

is_placeholder() {
  local value="${1:-}"
  [ -z "$value" ] \
    || [[ "$value" == change_me* ]] \
    || [ "$value" = "paste_your_github_pat_here" ] \
    || [ "$value" = "your_github_username" ]
}

prepare_source() {
  local parent
  parent="$(dirname "$INSTALL_DIR")"
  run_as_root mkdir -p "$parent"
  if [ -d "$INSTALL_DIR/.git" ]; then
    log "更新已有仓库：$INSTALL_DIR"
    cd "$INSTALL_DIR"
    git remote set-url origin "$REPO_URL" || true
    git fetch origin "$BRANCH"
    git checkout "$BRANCH"
    if ! git pull --ff-only origin "$BRANCH"; then
      if [ "$FORCE_RESET" = "1" ]; then
        log "快进失败，按 PPLUS_FORCE_RESET=1 强制重置到 origin/$BRANCH"
        git reset --hard "origin/$BRANCH"
      else
        err "已有仓库存在本地改动或分叉，无法快进。确认可覆盖后设置 PPLUS_FORCE_RESET=1 再运行。"
        exit 1
      fi
    fi
  elif [ -e "$INSTALL_DIR" ]; then
    err "$INSTALL_DIR 已存在但不是 Git 仓库。请换 PPLUS_INSTALL_DIR 或手动清理。"
    exit 1
  else
    log "克隆仓库：$REPO_URL#$BRANCH -> $INSTALL_DIR"
    git clone --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
  fi
}

prepare_env() {
  cd "$INSTALL_DIR"
  if [ ! -f "$ENV_FILE" ]; then
    cp .env.docker.example "$ENV_FILE"
    chmod 600 "$ENV_FILE" 2>/dev/null || true
  fi

  local mysql_password admin_password token_secret current_proxy
  mysql_password="$(get_env_value MYSQL_ROOT_PASSWORD "$ENV_FILE")"
  if is_placeholder "$mysql_password"; then
    mysql_password="$(random_hex 20)"
    set_env_value MYSQL_ROOT_PASSWORD "$mysql_password" "$ENV_FILE"
  fi
  if is_placeholder "$(get_env_value DB_PASSWORD "$ENV_FILE")"; then
    set_env_value DB_PASSWORD "$mysql_password" "$ENV_FILE"
  fi

  admin_password="$(get_env_value ADMIN_PASSWORD "$ENV_FILE")"
  if is_placeholder "$admin_password"; then
    admin_password="pplus-$(random_hex 10)"
    set_env_value ADMIN_PASSWORD "$admin_password" "$ENV_FILE"
  fi
  if is_placeholder "$(get_env_value ADMIN_TOKEN_SECRET "$ENV_FILE")"; then
    token_secret="$(random_hex 32)"
    set_env_value ADMIN_TOKEN_SECRET "$token_secret" "$ENV_FILE"
  fi

  set_env_value REGISTRATION_MODE "http" "$ENV_FILE"
  set_env_value REGISTER_SESSION_ADDON_MODE "1" "$ENV_FILE"
  set_env_value PPLUS_MOTHER_BATCH_CHECK_CODEX_USAGE "1" "$ENV_FILE"

  if [ -n "${PPLUS_PROXY:-}" ]; then
    set_env_value PROXY "$PPLUS_PROXY" "$ENV_FILE"
    set_env_value ORDER_PROXY "${PPLUS_ORDER_PROXY:-$PPLUS_PROXY}" "$ENV_FILE"
    set_env_value REGISTER_PROXY "${PPLUS_REGISTER_PROXY:-$PPLUS_PROXY}" "$ENV_FILE"
  else
    current_proxy="$(get_env_value PROXY "$ENV_FILE")"
    if [ "$current_proxy" = "http://127.0.0.1:18997" ]; then
      set_env_value PROXY "" "$ENV_FILE"
      set_env_value ORDER_PROXY "" "$ENV_FILE"
      set_env_value REGISTER_PROXY "" "$ENV_FILE"
    fi
  fi

  log "环境文件已准备：$INSTALL_DIR/$ENV_FILE"
  log "后台初始密码：$(get_env_value ADMIN_PASSWORD "$ENV_FILE")"
}

start_stack() {
  cd "$INSTALL_DIR"
  if [ ! -f "$COMPOSE_FILE" ]; then
    err "找不到 compose 文件：$INSTALL_DIR/$COMPOSE_FILE"
    exit 1
  fi
  log "校验 compose 配置..."
  docker_compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config --quiet
  log "构建并启动服务..."
  docker_compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d --build
}

wait_health() {
  cd "$INSTALL_DIR"
  local port url
  port="$(get_env_value APP_PORT "$ENV_FILE")"
  port="${port:-3000}"
  url="http://${APP_URL_HOST}:${port}/healthz"
  log "等待健康检查：$url"
  for _ in $(seq 1 90); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      log "部署完成： http://${APP_URL_HOST}:${port}/admin"
      docker_compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" ps
      return 0
    fi
    sleep 2
  done
  err "服务未在预期时间内健康，输出最近 app 日志。"
  docker_compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" logs --tail=180 app >&2 || true
  exit 1
}

main() {
  ensure_base_tools
  ensure_docker
  prepare_source
  prepare_env
  start_stack
  wait_health
  log "标注：完整可用可MFA，未测并发"
}

main "$@"
