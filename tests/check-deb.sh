#!/usr/bin/env bash
set -euo pipefail

# Only for locally built packages targeting a matching host.

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 2 ]] || fail "Usage: bash tests/check-deb.sh FILE.deb X.Y"
deb="$1"
ver="$2"
[[ -f "$deb" ]] || fail "Missing package file: $deb"
[[ "$ver" =~ ^[0-9]+\.[0-9]+$ ]] || fail "Invalid PHP X.Y version: $ver"

for cmd in dpkg-deb dpkg php-config; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Required command not found: $cmd"
done

php_full="$(php-config --version)"
[[ "$php_full" =~ ^([0-9]+\.[0-9]+)\.[0-9]+([^0-9].*)?$ ]] || fail "Unexpected php-config --version: $php_full"
php_mm="${BASH_REMATCH[1]}"
[[ "$php_mm" == "$ver" ]] || fail "php-config --version ($php_full) does not match $ver"

ext_dir="$(php-config --extension-dir)"
abi="$(basename "$ext_dir")"
[[ -n "$abi" && "$abi" != "$ext_dir" ]] || fail "Unexpected extension-dir: $ext_dir"

host_arch="$(dpkg --print-architecture)"
pkg="$(dpkg-deb -f "$deb" Package)"
pkg_ver="$(dpkg-deb -f "$deb" Version)"
arch="$(dpkg-deb -f "$deb" Architecture)"
deps="$(dpkg-deb -f "$deb" Depends)"

exp_pkg="php${ver}-guard"
exp_deps="php${ver}-common"

[[ "$pkg" == "$exp_pkg" ]] || fail "Package mismatch: got '$pkg', expected '$exp_pkg'"
[[ -n "$pkg_ver" ]] || fail "Version field is empty"
[[ "$arch" == "$host_arch" ]] || fail "Architecture mismatch: got '$arch', expected '$host_arch'"
[[ "$deps" == "$exp_deps" ]] || fail "Depends mismatch: got '$deps', expected '$exp_deps'"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
dpkg-deb -x "$deb" "$tmpdir"

mapfile -d '' so_matches < <(find "$tmpdir" -type f -name 'guard.so' -print0)
[[ ${#so_matches[@]} -eq 1 ]] || fail "Expected exactly 1 guard.so in payload, found ${#so_matches[@]}"

so_rel="usr/lib/php/${abi}/guard.so"
ini_rel="etc/php/${ver}/mods-available/guard.ini"
rules_rel="etc/php-guard/${ver}/rules.conf"

for rel in "$so_rel" "$ini_rel" "$rules_rel"; do
  [[ -f "${tmpdir}/${rel}" && -s "${tmpdir}/${rel}" ]] || fail "Missing or empty payload file: $rel"
done
[[ "${so_matches[0]}" == "${tmpdir}/${so_rel}" ]] || fail "guard.so at unexpected path: ${so_matches[0]#"${tmpdir}/"}"

printf 'OK: %s %s (%s) Depends=%s\n' "$pkg" "$pkg_ver" "$arch" "$deps"
printf 'PHP=%s ABI=%s\n' "$php_full" "$abi"
printf 'Files: %s, %s, %s\n' "$so_rel" "$ini_rel" "$rules_rel"
