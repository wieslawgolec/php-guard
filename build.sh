#!/usr/bin/env bash
# build.sh — builds phpguard for all detected PHP versions or a selected one
set -euo pipefail

SCRIPT_PATH="$(readlink -f -- "${BASH_SOURCE[0]}")"
SRC_DIR="$(dirname -- "$SCRIPT_PATH")"
BUILD_ROOT="${SRC_DIR}/build"

detect_versions() {
    local f v
    for f in /usr/bin/phpize[0-9]*.[0-9]*; do
        [ -f "$f" ] && [ -x "$f" ] || continue
        v=${f#/usr/bin/phpize}
        [[ $v =~ ^[0-9]+\.[0-9]+$ ]] || continue
        printf '%s\n' "$v"
    done | sort -V
}

build_for() {
    local ver="$1"
    local phpize="${2:-phpize${ver}}"
    local phpconfig="${3:-php-config${ver}}"

    if ! type -P "$phpize" >/dev/null 2>&1; then
        echo "SKIP: $phpize not found" >&2
        return 1
    fi
    if ! type -P "$phpconfig" >/dev/null 2>&1; then
        echo "SKIP: $phpconfig not found" >&2
        return 1
    fi

    phpize="$(type -P "$phpize")"
    [[ "$phpize" == /* ]] || phpize="${PWD}/${phpize}"
    phpconfig="$(type -P "$phpconfig")"
    [[ "$phpconfig" == /* ]] || phpconfig="${PWD}/${phpconfig}"

    local bdir="${BUILD_ROOT}/php${ver}"
    echo "=== Building for PHP ${ver} ==="
    rm -rf "$bdir"
    mkdir -p "$bdir"
    cp "${SRC_DIR}/guard.c" "${SRC_DIR}/guard_log.c" \
       "${SRC_DIR}/guard_policy.c" "${SRC_DIR}/guard_rules.c" \
       "${SRC_DIR}/guard_internal.h" "${SRC_DIR}/guard_log.h" \
       "${SRC_DIR}/guard_policy.h" "${SRC_DIR}/guard_rules.h" \
       "${SRC_DIR}/config.m4" "$bdir/"

    (
        cd "$bdir"
        "$phpize"
        ./configure --with-php-config="$phpconfig" --enable-guard
        make -j"$(nproc)"
    )

    local so="${bdir}/modules/guard.so"
    if [[ ! -f "$so" ]]; then
        echo "ERROR: expected ${so} was not built" >&2
        return 1
    fi

    echo "OK: ${so}"
}

main() {
    local v
    for v in "$@"; do
        if [[ ! "$v" =~ ^[0-9]+\.[0-9]+$ ]]; then
            echo "ERROR: invalid PHP version '${v}' (expected major.minor, e.g. 8.3)" >&2
            return 2
        fi
    done

    mkdir -p "$BUILD_ROOT"
    if [[ $# -gt 0 ]]; then
        for v in "$@"; do build_for "$v"; done
    else
        local versions
        versions="$(detect_versions)"
        if [[ -z "$versions" ]]; then
            local missing=""
            type -P phpize >/dev/null 2>&1 || missing="phpize"
            type -P php-config >/dev/null 2>&1 || missing="${missing:+${missing} }php-config"
            if [[ -n "$missing" ]]; then
                echo "No versioned phpize found in /usr/bin/ and missing ${missing} on PATH — install php-dev packages" >&2
                exit 1
            fi
            local raw_ver ver
            if ! raw_ver="$(command php-config --version)"; then
                echo "ERROR: failed to query version from php-config --version" >&2
                exit 1
            fi
            if [[ ! "$raw_ver" =~ ^([0-9]+\.[0-9]+)(\.[0-9]+[^[:space:]]*)?$ ]]; then
                echo "ERROR: malformed PHP version from php-config --version: '${raw_ver}'" >&2
                exit 1
            fi
            ver="${BASH_REMATCH[1]}"
            build_for "$ver" "phpize" "php-config"
        else
            for v in $versions; do build_for "$v"; done
        fi
    fi
}

main "$@"
