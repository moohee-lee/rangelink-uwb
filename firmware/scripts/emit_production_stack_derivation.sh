#!/usr/bin/env bash
set -uo pipefail

# Emit a non-authoritative, fail-only stack-contract derivation while
# preserving the checker status that already denied the release.  The caller
# supplies the fully sealed/network-sandboxed derivation command as argv; this
# helper never writes a release artifact or changes a failed gate into PASS.
if [[ $# -lt 2 || ! "$1" =~ ^[1-9][0-9]*$ || "$1" -gt 255 ]]; then
    printf '%s\n' 'invalid production stack checker failure status' >&2
    exit 125
fi

checker_status="$1"
shift

umask 077
diagnostic_root="$(/usr/bin/mktemp -d \
    "${TMPDIR:-/tmp}/rangelink-stack-derivation.XXXXXXXX")" || {
    printf '%s\n' \
        'non-authoritative stack derivation framing setup failed' >&2
    exit "${checker_status}"
}
payload="${diagnostic_root}/payload.bin"
cleanup() {
    /bin/rm -rf -- "${diagnostic_root}"
}
trap cleanup EXIT HUP INT TERM

# Capture the child as opaque bytes.  Only their base64 representation is
# written between the outer records, so a malicious/faulty deriver cannot
# forge a BEGIN/END delimiter in the release log.
if "$@" >"${payload}" 2>&1; then
    derivation_status=0
else
    derivation_status=$?
fi
payload_bytes="$(/usr/bin/wc -c <"${payload}" | /usr/bin/tr -d '[:space:]')"
payload_sha256="$(/usr/bin/shasum -a 256 "${payload}" | \
    /usr/bin/awk '{print $1}')"
nonce="$(LC_ALL=C /usr/bin/od -An -N16 -tx1 /dev/urandom | \
    /usr/bin/tr -d '[:space:]')"
if [[ ! "${payload_bytes}" =~ ^[0-9]+$ ||
      ! "${payload_sha256}" =~ ^[0-9a-f]{64}$ ||
      ! "${nonce}" =~ ^[0-9a-f]{32}$ ]]; then
    printf '%s\n' \
        'non-authoritative stack derivation framing metadata failed' >&2
    exit "${checker_status}"
fi

printf '=== RANGELINK NON-AUTHORITATIVE STACK DERIVATION BEGIN nonce=%s encoding=base64 bytes=%s sha256=%s ===\n' \
    "${nonce}" "${payload_bytes}" "${payload_sha256}" >&2
framing_status=0
if /usr/bin/base64 <"${payload}" >&2; then
    :
else
    framing_status=$?
fi
printf '=== RANGELINK NON-AUTHORITATIVE STACK DERIVATION END nonce=%s checker_status=%s derivation_status=%s framing_status=%s ===\n' \
    "${nonce}" "${checker_status}" "${derivation_status}" \
    "${framing_status}" >&2

exit "${checker_status}"
