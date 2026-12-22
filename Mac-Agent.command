#!/bin/bash
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then echo 'Run Start.command first.'; exit 1; fi
exec .venv/bin/python agent/mac_security.py "$@"
