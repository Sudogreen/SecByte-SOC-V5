#!/bin/bash
set -eu
cd "$(dirname "$0")"
export SECBYTE_SIMULATE=1 SECBYTE_PORT=3102
exec bash Start.command
