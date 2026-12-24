#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
firmware_dir="$(cd "${script_dir}/.." && pwd)"
library_dir="${firmware_dir}/lib"
test_dir="${firmware_dir}/test_native"
repository_dir="$(cd "${firmware_dir}/.." && pwd)"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/rangelink-native.XXXXXX")"

# Security tests must remain executable. A large disabled block can otherwise
# make the aggregate PASS count look green while removing the assertions that
# define rollback, authority, credential, or recovery safety.
disabled_test_pattern='^[[:space:]]*#[[:space:]]*if[[:space:]]+0([[:space:]]|$)'
if command -v rg >/dev/null 2>&1; then
    disabled_security_tests="$({
        rg -n "${disabled_test_pattern}" \
            "${test_dir}" "${firmware_dir}/test_standalone" || true
    })"
elif command -v grep >/dev/null 2>&1; then
    # POSIX ERE equivalent of the ripgrep pattern above. The gate stays
    # fail-closed: only the scanner implementation changes, not the rule.
    disabled_security_tests="$({
        grep -rnE --include='*.cpp' --include='*.h' --include='*.hpp' \
            --include='*.cc' --include='*.c' "${disabled_test_pattern}" \
            "${test_dir}" "${firmware_dir}/test_standalone" || true
    })"
else
    printf '%s\n' 'ripgrep or POSIX grep is required for the disabled-test source gate' >&2
    exit 2
fi
if [[ -n "${disabled_security_tests}" ]]; then
    printf '%s\n' 'Disabled firmware security tests are forbidden:' >&2
    printf '%s\n' "${disabled_security_tests}" >&2
    exit 2
fi

cleanup() {
    rm -rf -- "${build_dir}"
}
trap cleanup EXIT

cxx="${CXX:-c++}"
common_flags=(
    -std=c++17
    -O1
    -g
    -fno-omit-frame-pointer
    -Wall
    -Wextra
    -Wpedantic
    -Werror
    -Wno-deprecated-declarations
    -DRANGELINK_NATIVE_TESTING=1
    -I"${test_dir}"
    -I"${repository_dir}/protocol/generated/cpp"
)

sources=("${test_dir}"/*.cpp)
for library in "${library_dir}"/*; do
    if [[ -d "${library}/src" ]]; then
        common_flags+=("-I${library}/src")
        for source in "${library}"/src/*.cpp; do
            if [[ -f "${source}" ]]; then
                sources+=("${source}")
            fi
        done
    fi
done

if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists openssl; then
    printf '%s\n' 'OpenSSL development package is required for production crypto host tests' >&2
    exit 2
fi
openssl_cflags_text="$(pkg-config --cflags openssl)"
openssl_libs_text="$(pkg-config --libs openssl)"
if [[ -n "${openssl_cflags_text}" ]]; then
    read -r -a openssl_cflags <<< "${openssl_cflags_text}"
    common_flags+=("${openssl_cflags[@]}")
fi
read -r -a openssl_libs <<< "${openssl_libs_text}"

sanitizer_flag=""
if [[ "${RANGELINK_SANITIZERS:-auto}" != "off" ]]; then
    printf '%s\n' 'int main() { return 0; }' > "${build_dir}/sanitizer_probe.cpp"
    if "${cxx}" -std=c++17 -fsanitize=address,undefined \
        "${build_dir}/sanitizer_probe.cpp" -o "${build_dir}/sanitizer_probe" \
        >/dev/null 2>&1; then
        sanitizer_flag="-fsanitize=address,undefined"
        printf '%s\n' 'Native sanitizers: address,undefined'
    elif [[ "${RANGELINK_SANITIZERS:-auto}" == "required" ]]; then
        printf '%s\n' 'Compiler does not support required ASan/UBSan flags' >&2
        exit 2
    else
        printf '%s\n' 'Native sanitizers: unavailable (continuing with strict warnings)'
    fi
fi

if [[ -n "${sanitizer_flag}" ]]; then
    "${cxx}" "${common_flags[@]}" "${sanitizer_flag}" \
        "${sources[@]}" "${openssl_libs[@]}" -o "${build_dir}/rangelink_core_tests"
else
    "${cxx}" "${common_flags[@]}" \
        "${sources[@]}" "${openssl_libs[@]}" -o "${build_dir}/rangelink_core_tests"
fi

default_asan_options="halt_on_error=1"
if [[ "$(uname -s)" != "Darwin" ]]; then
    default_asan_options="detect_leaks=1:${default_asan_options}"
fi

ASAN_OPTIONS="${ASAN_OPTIONS:-${default_asan_options}}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "${build_dir}/rangelink_core_tests"

sh "${script_dir}/run_failure_journal_tests.sh"
sh "${script_dir}/run_lan_tx_diagnostics_tests.sh"
