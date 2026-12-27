#!/usr/bin/env bash
# Install one built package into a fresh environment and run the tests against it.
# Usage: scripts/test_package.sh <python version> <wheel or sdist>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "expected one Python version and one package file, got: $*" >&2
  exit 2
fi
python="$1"
package="$2"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

uv venv --quiet --no-project --python "$python" "$work/venv"
export VIRTUAL_ENV="$work/venv"
uv export --quiet --locked --only-group dev --no-hashes --output-file "$work/dev.txt"
uv pip install --quiet --requirements "$work/dev.txt"
# Only a source package may be compiled here; a wheel has to install as it is.
case "$package" in
  *.whl) uv pip install --no-deps --only-binary :all: "$package" ;;
  *) uv pip install --no-deps "$package" ;;
esac

"$work/venv/bin/python" - <<'PY'
import platform
import sys

import pnet._core

path = pnet._core.__file__
assert path.startswith(sys.prefix), f"tests would use {path}, not the installed package"
print(f"Testing {path} on Python {platform.python_version()} {platform.machine()}")
PY
"$work/venv/bin/python" -m pytest -q
