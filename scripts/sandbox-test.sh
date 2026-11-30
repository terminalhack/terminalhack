#!/usr/bin/env bash
# Reproducible test environment for sandboxes where the repo's own .venv
# cannot be modified (e.g. read-only mount) and the system Python is < 3.11.
#
# Key detail: install with `uv sync --frozen` so the *locked* dependency
# versions from uv.lock are used. Resolving fresh from pyproject.toml pulls
# newer Starlette (1.3.x), whose TestClient emits a deprecation warning that
# `filterwarnings = ["error"]` turns into a collection error for every
# tests/test_web_*.py file. The lock pins Starlette 1.0.0, which is clean.
#
# Usage:
#   scripts/sandbox-test.sh            # full suite
#   scripts/sandbox-test.sh tests/test_web_sessions.py -q
set -euo pipefail

ENV_DIR="${THK_ENV_DIR:-/tmp/thk314}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uvcache}"
export UV_PROJECT_ENVIRONMENT="$ENV_DIR"

if [ ! -x "$ENV_DIR/bin/python" ]; then
  uv venv --python 3.14 "$ENV_DIR"
fi

uv sync --frozen --extra dev --python "$ENV_DIR/bin/python"

if [ "$#" -eq 0 ]; then
  exec "$ENV_DIR/bin/python" -m pytest
else
  exec "$ENV_DIR/bin/python" -m pytest "$@"
fi
