#!/usr/bin/env bash

# Select a canonical, permission-safe parent for production build scratch.
# The operating system may supply TMPDIR through a trusted ancestor alias
# (macOS commonly uses /var -> /private/var) and may include a trailing slash.
# The validated physical directory, rather than that lexical spelling, is the
# authority.  A leaf symlink is still rejected so that its identity cannot be
# swapped independently of the directory we validate.

rangelink_temp_error() {
    printf 'production temp root: %s\n' "$1" >&2
    return 1
}

rangelink_temp_directory_status() {
    local path="$1"
    local system
    system="$(/usr/bin/uname -s)" || return 1
    case "${system}" in
        Darwin)
            local raw owner permissions device inode
            raw="$(/usr/bin/stat -f '%u %p %d %i' -- "${path}")" ||
                return 1
            read -r owner permissions device inode <<<"${raw}"
            permissions="${permissions: -4}"
            printf '%s %o %s %s\n' "${owner}" \
                "$((8#${permissions}))" "${device}" "${inode}"
            ;;
        Linux)
            /usr/bin/stat -c '%u %a %d %i' -- "${path}"
            ;;
        *)
            rangelink_temp_error "unsupported host operating system"
            ;;
    esac
}

rangelink_canonical_temp_parent() {
    local explicit=0
    local requested
    if [[ "${TMPDIR+x}" == x ]]; then
        explicit=1
        requested="${TMPDIR}"
    else
        requested=/tmp
    fi
    if [[ -z "${requested}" || "${requested}" != /* ||
          "${requested}" == *$'\n'* || "${requested}" == *$'\r'* ||
          "${requested}" == *$'\t'* ]]; then
        rangelink_temp_error "TMPDIR is not an absolute bounded path"
        return 1
    fi
    local requested_leaf="${requested}"
    while [[ "${requested_leaf}" != / && "${requested_leaf}" == */ ]]; do
        requested_leaf="${requested_leaf%/}"
    done
    if (( explicit )) && [[ -L "${requested_leaf}" ]]; then
        rangelink_temp_error "explicit TMPDIR may not be a symbolic link"
        return 1
    fi

    local physical
    physical="$(CDPATH= cd -P -- "${requested}" 2>/dev/null && pwd -P)" || {
        rangelink_temp_error "TMPDIR is unavailable"
        return 1
    }
    if [[ -z "${physical}" || "${physical}" != /* ||
          "${physical}" == *$'\n'* || "${physical}" == *$'\r'* ||
          "${physical}" == *$'\t'* || -L "${physical}" ]]; then
        rangelink_temp_error "TMPDIR physical identity is invalid"
        return 1
    fi
    local before after owner mode device inode
    before="$(rangelink_temp_directory_status "${physical}")" || {
        rangelink_temp_error "TMPDIR status is unavailable"
        return 1
    }
    read -r owner mode device inode <<<"${before}"
    if [[ ! "${owner}" =~ ^[0-9]+$ || ! "${mode}" =~ ^[0-7]{3,4}$ ||
          ! "${device}" =~ ^[0-9]+$ || ! "${inode}" =~ ^[0-9]+$ ]]; then
        rangelink_temp_error "TMPDIR status is malformed"
        return 1
    fi
    local current_uid
    current_uid="$(/usr/bin/id -u)" || return 1
    if [[ "${owner}" == "${current_uid}" ]]; then
        if [[ "${mode}" != 700 ]]; then
            rangelink_temp_error "user-owned TMPDIR must be mode 0700"
            return 1
        fi
    elif [[ "${owner}" == 0 && "${mode}" == 1777 ]]; then
        :
    else
        rangelink_temp_error \
            "TMPDIR must be user-private or root-owned sticky mode 1777"
        return 1
    fi
    after="$(rangelink_temp_directory_status "${physical}")" || return 1
    if [[ "${after}" != "${before}" ]]; then
        rangelink_temp_error "TMPDIR identity changed during validation"
        return 1
    fi
    printf '%s\n' "${physical}"
}

rangelink_make_private_temp_directory() {
    local prefix="$1"
    if [[ -z "${prefix}" || "${prefix}" == *[!A-Za-z0-9._-]* ]]; then
        rangelink_temp_error "temporary directory prefix is invalid"
        return 1
    fi
    local parent parent_before parent_after generated physical status
    local owner mode device inode current_uid confirmed_parent
    parent="$(rangelink_canonical_temp_parent)" || return 1
    parent_before="$(rangelink_temp_directory_status "${parent}")" || {
        rangelink_temp_error "TMPDIR status is unavailable before creation"
        return 1
    }
    generated="$(/usr/bin/mktemp -d "${parent}/${prefix}.XXXXXX")" || {
        rangelink_temp_error "private temporary directory creation failed"
        return 1
    }
    # This is deliberately non-recursive: on any post-create validation
    # failure only the exact, expected-empty mktemp directory may be removed.
    rangelink_discard_generated_temp_directory() {
        /bin/rmdir -- "${generated}" 2>/dev/null || true
    }
    physical="$(CDPATH= cd -P -- "${generated}" 2>/dev/null && pwd -P)" || {
        rangelink_temp_error "created temporary directory is unavailable"
        rangelink_discard_generated_temp_directory
        return 1
    }
    if [[ "${physical}" != "${generated}" || -L "${generated}" ||
          "${generated%/*}" != "${parent}" ]]; then
        rangelink_temp_error "created temporary directory identity is invalid"
        rangelink_discard_generated_temp_directory
        return 1
    fi
    status="$(rangelink_temp_directory_status "${generated}")" || {
        rangelink_discard_generated_temp_directory
        return 1
    }
    read -r owner mode device inode <<<"${status}"
    current_uid="$(/usr/bin/id -u)" || {
        rangelink_discard_generated_temp_directory
        return 1
    }
    if [[ "${owner}" != "${current_uid}" || "${mode}" != 700 ||
          ! "${device}" =~ ^[0-9]+$ || ! "${inode}" =~ ^[0-9]+$ ]]; then
        rangelink_temp_error "created temporary directory is not private"
        rangelink_discard_generated_temp_directory
        return 1
    fi
    confirmed_parent="$(rangelink_canonical_temp_parent)" || {
        rangelink_discard_generated_temp_directory
        return 1
    }
    parent_after="$(rangelink_temp_directory_status "${parent}")" || {
        rangelink_discard_generated_temp_directory
        return 1
    }
    if [[ "${confirmed_parent}" != "${parent}" ||
          "${parent_after}" != "${parent_before}" ]]; then
        rangelink_temp_error "TMPDIR identity changed during creation"
        rangelink_discard_generated_temp_directory
        return 1
    fi
    unset -f rangelink_discard_generated_temp_directory
    printf '%s\n' "${generated}"
}
