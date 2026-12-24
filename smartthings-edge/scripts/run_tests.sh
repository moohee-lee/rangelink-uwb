#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
edge_root=$(CDPATH= cd -- "$script_dir/.." && pwd)

find_lua() {
  if [ -n "${LUA:-}" ] && [ -x "$LUA" ]; then printf '%s\n' "$LUA"; return; fi
  if [ -x /opt/homebrew/opt/lua@5.4/bin/lua ]; then
    printf '%s\n' /opt/homebrew/opt/lua@5.4/bin/lua
    return
  fi
  command -v lua5.4 2>/dev/null || command -v lua 2>/dev/null || true
}

lua_bin=$(find_lua)
if [ -z "$lua_bin" ] || [ "$("$lua_bin" -e 'io.write(_VERSION)')" != "Lua 5.4" ]; then
  echo "Lua 5.4 is required. Install with: brew install lua@5.4" >&2
  echo "Override discovery with: LUA=/path/to/lua5.4 LUAC=/path/to/luac5.4" >&2
  exit 1
fi

if [ -n "${LUAC:-}" ] && [ -x "$LUAC" ]; then
  luac_bin=$LUAC
else
  lua_dir=$(CDPATH= cd -- "$(dirname -- "$lua_bin")" && pwd)
  if [ -x "$lua_dir/luac" ]; then luac_bin=$lua_dir/luac; else luac_bin=$(command -v luac || true); fi
fi
luac_version=$(${luac_bin:-false} -v 2>&1 || true)
case "$luac_version" in
  "Lua 5.4"*) ;;
  *)
  echo "luac 5.4 is required. Install with: brew install lua@5.4" >&2
  exit 1
  ;;
esac

if [ -n "${LUACHECK:-}" ] && [ -x "$LUACHECK" ]; then
  luacheck_bin=$LUACHECK
elif command -v luacheck >/dev/null 2>&1; then
  luacheck_bin=$(command -v luacheck)
elif [ -x "${HOME}/.luarocks/bin/luacheck" ]; then
  luacheck_bin=${HOME}/.luarocks/bin/luacheck
else
  echo "luacheck for Lua 5.4 is required. Install with:" >&2
  echo "luarocks --lua-version=5.4 --lua-dir=/opt/homebrew/opt/lua@5.4 --local install luacheck" >&2
  exit 1
fi

LUA="$lua_bin" node --test "$edge_root/scripts/tests/"*.js
LUA="$lua_bin" python3 "$edge_root/tests/test_contract.py"
python3 -m unittest discover -s "$edge_root/scripts/tests" -p test_analyze_timing.py
"$lua_bin" "$edge_root/tests/lua/test_domain.lua"
"$lua_bin" "$edge_root/tests/lua/test_lan21.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_context.lua"
"$lua_bin" "$edge_root/tests/lua/test_runtime_owner.lua"
"$lua_bin" "$edge_root/tests/lua/test_runtime_ingress.lua"
"$lua_bin" "$edge_root/tests/lua/test_capsule_core.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_capsule_backend.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_capsule_adapter.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_transport_adapter.lua"
"$lua_bin" "$edge_root/tests/lua/test_failure_journal.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_protocol_adapter.lua"
"$lua_bin" "$edge_root/tests/lua/test_tls_peer_authority.lua"
"$lua_bin" "$edge_root/tests/lua/test_x509_san.lua"
"$lua_bin" "$edge_root/tests/lua/test_sdk_uuid.lua"
"$lua_bin" "$edge_root/tests/lua/test_envelope_json.lua"
"$lua_bin" "$edge_root/tests/lua/test_stored_snapshot.lua"
"$lua_bin" "$edge_root/tests/lua/test_computation_cache.lua"
"$lua_bin" "$edge_root/tests/lua/test_canonical_snapshot.lua"
"$lua_bin" "$edge_root/tests/lua/test_sha256.lua"
"$lua_bin" "$edge_root/tests/lua/test_registration_configuration.lua"
"$lua_bin" "$edge_root/tests/lua/test_wifi_power_configuration.lua"
"$lua_bin" "$edge_root/tests/lua/test_runtime_clock.lua"
"$lua_bin" "$edge_root/tests/lua/test_runtime_metrics.lua"
"$lua_bin" "$edge_root/tests/lua/test_range_metrics.lua"
"$lua_bin" "$edge_root/tests/lua/test_controller_challenge.lua"
"$lua_bin" "$edge_root/tests/lua/test_controller_rotation.lua"
"$lua_bin" "$edge_root/tests/lua/test_tls_identity_rotation.lua"
"$lua_bin" "$edge_root/tests/lua/test_tls_rotation_capsule.lua"
"$lua_bin" "$edge_root/tests/lua/test_board_children_adapter.lua"
"$lua_bin" "$edge_root/tests/lua/test_production_runtime.lua"
"$lua_bin" "$edge_root/tests/lua/test_production_handlers.lua"
"$lua_bin" "$edge_root/tests/lua/test_driver_startup.lua"
find "$edge_root/driver/src" "$edge_root/tests" -type f -name '*.lua' -exec "$luac_bin" -p {} +
(cd "$edge_root" && "$luacheck_bin" driver/src tests)

test_tmp=$(mktemp -d "${TMPDIR:-/tmp}/uwb-edge-tests.XXXXXX")
trap 'rm -rf -- "$test_tmp"' EXIT HUP INT TERM
board_id=AAECAwQFBgcICQoLDA0ODw
PYTHONPATH="$edge_root/simulator" python3 -c \
  'from pathlib import Path; import sys; from board_simulator import generate_test_pki; generate_test_pki(Path(sys.argv[1]), sys.argv[2])' \
  "$test_tmp/pki" "$board_id"
python3 "$edge_root/scripts/prepare_driver.py" \
  --namespace testnamespace \
  --ca-cert "$test_tmp/pki/test-ca.pem" \
  --output "$test_tmp/prepared"
LUA="$lua_bin" python3 "$edge_root/scripts/run_packaged_tests.py" "$test_tmp/prepared"
find "$test_tmp/prepared/driver/src" -type f -name '*.lua' -exec "$luac_bin" -p {} +

if [ -n "${SMARTTHINGS:-}" ] && [ -x "$SMARTTHINGS" ]; then
  smartthings_bin=$SMARTTHINGS
else
  smartthings_bin=$(command -v smartthings || true)
fi
if [ -z "$smartthings_bin" ]; then
  if [ "${REQUIRE_SMARTTHINGS_CLI:-0}" = "1" ]; then
    echo "Official SmartThings CLI is required. Install with:" >&2
    echo "brew install smartthingscommunity/smartthings/smartthings" >&2
    exit 1
  fi
  echo "SmartThings CLI not found; capability dry-runs and build-only packaging skipped."
else
  for capability in registrationControl registrationStatus registrationApproval registrationManagement rangingStatus pairingStatus rangelinkPhoneManagement rangelinkPhoneDirectory rangelinkApprovedPhone rangelinkPendingPhone rangelinkPhoneRange; do
    "$smartthings_bin" capabilities:create \
      --dry-run \
      --namespace testnamespace \
      --input "$edge_root/capabilities/$capability/definition.json" \
      --json > "$test_tmp/$capability.dry-run.json"
    python3 -m json.tool "$test_tmp/$capability.dry-run.json" >/dev/null
  done

  "$smartthings_bin" edge:drivers:package \
    --build-only "$test_tmp/uwb-edge-test-only.zip" \
    "$test_tmp/prepared/driver"
  python3 - "$test_tmp/uwb-edge-test-only.zip" <<'PY'
import sys
import zipfile

archive = sys.argv[1]
with zipfile.ZipFile(archive) as package:
    names = set(package.namelist())
    package_bytes = sum(
        len(package.read(name)) for name in names if not name.endswith("/")
    )
    if package_bytes > 655_360 - 8_192:
        raise SystemExit(
            f"build-only package exceeds release budget: {package_bytes} bytes"
        )
    source_bytes = sum(
        len(package.read(name)) for name in names
        if not name.endswith("/") and (name.startswith("src/") or "/src/" in name)
    )
    if source_bytes > 524_288 - 2_048:
        raise SystemExit(
            f"build-only source exceeds Hub download budget: {source_bytes} bytes"
        )
    required_suffixes = {
        "config.yml", "profiles/uwb-bridge.yml", "src/init.lua",
        "src/board_runtime.lua",
        "src/board-root-ca.pem", "src/domain/board_identity.lua",
        "src/protocol_contract.lua", "src/domain/lan_operation_hash.lua",
        "src/domain/lan_version.lua", "src/domain/lan_reconciliation.lua",
        "src/domain/legacy_state_reader.lua",
        "src/domain/capsule_proof.lua", "src/domain/capsule_proof_context.lua",
        "src/domain/capsule_slot.lua", "src/domain/capsule_terminal.lua",
        "src/domain/capsule_terminal_registry.lua",
        "src/domain/capsule_purge_reservation.lua",
        "src/domain/capsule_ab_store.lua",
        "src/board_capsule_backend.lua", "src/board_capsule_index.lua",
        "src/board_capsule_adapter.lua", "src/board_transport_adapter.lua",
        "src/board_protocol_adapter.lua", "src/tls_peer_authority.lua",
        "src/domain/controller_rotation.lua",
        "src/domain/tls_identity_rotation.lua",
        "src/board_children_adapter.lua", "src/production_runtime.lua",
    }
    for suffix in required_suffixes:
        if not any(name == suffix or name.endswith("/" + suffix) for name in names):
            raise SystemExit(f"build-only package missing {suffix}")
    for forbidden in (
        "src/domain/session_policy.lua",
        "src/connection.lua",
        "src/state_store.lua",
    ):
        if any(name == forbidden or name.endswith("/" + forbidden) for name in names):
            raise SystemExit(f"offline/legacy module leaked into package: {forbidden}")
    for name in names:
        if name.endswith("/"):
            continue
        raw = package.read(name)
        if b"PRIVATE KEY" in raw or b"__NAMESPACE__" in raw or b"verify_none" in raw.lower():
            raise SystemExit(f"unsafe content in build-only package: {name}")
print("SmartThings CLI build-only package contents validated")
PY
fi
rm -rf -- "$test_tmp"
trap - EXIT HUP INT TERM

echo "SmartThings Edge local verification passed; no account or Hub write was performed."
