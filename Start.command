#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  py=""
  for p in python3.12 python3.13 python3.11 python3; do
    if command -v "$p" >/dev/null && "$p" -c 'import sys; assert (3,11)<=sys.version_info[:2]<=(3,13)' 2>/dev/null; then py="$p";break; fi
  done
  if [ -z "$py" ]; then echo "Install Python 3.12 and retry."; exit 1; fi
  "$py" -m venv .venv
fi
if ! cmp -s backend/requirements.txt .venv/installed.txt; then
  .venv/bin/python -m pip install --disable-pip-version-check -r backend/requirements.txt
  cp backend/requirements.txt .venv/installed.txt
fi
test -f frontend/out/index.html || { echo 'Run make build to generate frontend/out';exit 1; }
exec .venv/bin/python launch.py
