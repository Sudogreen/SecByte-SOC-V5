#!/bin/bash
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p .local
if [ ! -f .local/docker.env ];then
  printf 'DB_PASSWORD=%s\nADMIN_PASSWORD=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 16)" >.local/docker.env
fi
dc=(docker compose --env-file .local/docker.env)
if [ "${1:-}" = stop ]; then "${dc[@]}" stop;exit;fi
"${dc[@]}" up -d --build
echo 'http://127.0.0.1:3100 • admin'
grep '^ADMIN_PASSWORD=' .local/docker.env
