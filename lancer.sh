#!/usr/bin/env bash
cd "$(dirname "$(readlink -f "$0")")"
PY="python3"
if [ -x ".venv/bin/python3" ]; then
    PY=".venv/bin/python3"
fi
exec "$PY" main.py "$@"
