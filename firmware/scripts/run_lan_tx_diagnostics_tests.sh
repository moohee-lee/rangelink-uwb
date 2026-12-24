#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/rangelink-lan-tx-diag.XXXXXX")
trap 'rm -rf -- "$temporary"' EXIT HUP INT TERM
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I"$root/lib/rangelink_production/src" \
  "$root/test_standalone/test_lan_tx_diagnostics.cpp" \
  -o "$temporary/test_lan_tx_diagnostics"
"$temporary/test_lan_tx_diagnostics"
