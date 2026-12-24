#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
temporary=$(mktemp -d "${TMPDIR:-/tmp}/rangelink-failure-journal.XXXXXX")
trap 'rm -rf -- "$temporary"' EXIT HUP INT TERM
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -DRANGELINK_INTEGRATION=1 \
  -I"$root/lib/rangelink_production/src" \
  "$root/lib/rangelink_production/src/failure_journal.cpp" \
  "$root/test_standalone/test_failure_journal.cpp" \
  -o "$temporary/test_failure_journal"
"$temporary/test_failure_journal"
