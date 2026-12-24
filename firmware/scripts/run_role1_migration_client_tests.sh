#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repository="$(CDPATH= cd -- "$script_dir/../.." && pwd)"
python="$repository/.venv/bin/python"

if [[ ! -x "$python" ]]; then
  echo "Missing canonical Python environment: $python" >&2
  echo "Create/refresh .venv using the repository setup instructions." >&2
  exit 2
fi

cd "$repository"
PYTHONDONTWRITEBYTECODE=1 "$python" -m unittest \
  firmware.scripts.tests.test_role1_migration_client -v
