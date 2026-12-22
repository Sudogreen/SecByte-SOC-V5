#!/bin/bash
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then echo "Run Start.command first, or follow the Docker instructions in README.md.";exit 1;fi
exec .venv/bin/python agent/monitor.py "$@"
