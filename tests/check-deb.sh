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
dpkg-deb -e "$deb" "$tmpdir/DEBIAN"

mapfile -d '' so_matches < <(find "$tmpdir" -type f -name 'guard.so' -print0)
[[ ${#so_matches[@]} -eq 1 ]] || fail "Expected exactly 1 guard.so in payload, found ${#so_matches[@]}"

so_rel="usr/lib/php/${abi}/guard.so"
ini_rel="etc/php/${ver}/mods-available/guard.ini"
rules_rel="etc/php-guard/${ver}/rules.conf"
whitelist_rel="etc/php-guard/${ver}/whitelist.conf"
rot_rel="etc/logrotate.d/php${ver}-guard"
f2b_rel="etc/fail2ban/filter.d/php${ver}-guard.conf"
share_rel="usr/share/php-guard/${ver}"
npy_rel="${share_rel}/guard-notifier.py"
env_rel="${share_rel}/notifier.env.example"
svc_rel="${share_rel}/php${ver}-guard-webhook-notifier.service"
inst_rel="${share_rel}/install-notifier.sh"

for rel in "$so_rel" "$ini_rel" "$rules_rel" "$whitelist_rel" "$rot_rel" "$f2b_rel" \
           "$npy_rel" "$env_rel" "$svc_rel" "$inst_rel"; do
  [[ -f "${tmpdir}/${rel}" && -s "${tmpdir}/${rel}" ]] || fail "Missing or empty payload file: $rel"
done
[[ "${so_matches[0]}" == "${tmpdir}/${so_rel}" ]] || fail "guard.so at unexpected path: ${so_matches[0]#"${tmpdir}/"}"

# The per-version fail2ban filter must carry the substituted version in
# its header/jail example, not the raw @PHP_VER@ placeholder.
grep -q "php${ver}-guard" "${tmpdir}/${f2b_rel}" \
  || fail "fail2ban filter not version-substituted (${f2b_rel})"
grep -q "@PHP_VER@" "${tmpdir}/${f2b_rel}" \
  && fail "raw @PHP_VER@ left in ${f2b_rel}"

# ---------------------------------------------------------------------------
# Optional WeCom notifier: raw material only, under /usr/share/php-guard/.
# Nothing notifier-related may ship in /etc and no unit may ship under
# /etc/systemd/system — the operator installs those (unit disabled) via
# install-notifier.sh after the package is installed.
# ---------------------------------------------------------------------------
[[ -x "${tmpdir}/${inst_rel}" ]] || fail "install-notifier.sh not executable in payload"
[[ -x "${tmpdir}/${npy_rel}" ]] || fail "guard-notifier.py not executable in payload"
[[ -e "${tmpdir}/etc/php-guard/${ver}/guard-notifier.py" ]] \
  && fail "notifier script must not ship in /etc/php-guard/${ver} (opt-in only)"
[[ -e "${tmpdir}/etc/php-guard/${ver}/notifier.env" ]] \
  && fail "notifier.env must not ship in /etc/php-guard/${ver} (opt-in only)"
[[ -e "${tmpdir}/etc/systemd/system" ]] \
  && fail "no systemd units may ship under /etc/systemd/system (created by install-notifier.sh)"

# systemd unit: rendered for this PHP version, disabled-by-default design
# (no restart loop on an unconfigured config).
grep -q "EnvironmentFile=-/etc/php-guard/${ver}/notifier.env" "${tmpdir}/${svc_rel}" \
  || fail "unit EnvironmentFile not version-substituted (${svc_rel})"
grep -q "ExecStart=/usr/bin/python3 /etc/php-guard/${ver}/guard-notifier.py" "${tmpdir}/${svc_rel}" \
  || fail "unit ExecStart not version-substituted (${svc_rel})"
grep -q "RestartPreventExitStatus=2" "${tmpdir}/${svc_rel}" \
  || fail "unit missing RestartPreventExitStatus=2 (${svc_rel})"
grep -q "@PHP_VER@" "${tmpdir}/${svc_rel}" \
  && fail "raw @PHP_VER@ left in ${svc_rel}"

# sample config: per-version log path substituted, no raw placeholder;
# the new filter settings must be documented in it
grep -q "/var/log/php${ver}-guard.log" "${tmpdir}/${env_rel}" \
  || fail "sample config PHPGUARD_LOG not version-substituted (${env_rel})"
grep -q "@PHP_VER@" "${tmpdir}/${env_rel}" \
  && fail "raw @PHP_VER@ left in ${env_rel}"
grep -q "^#LOG_FUNC_FILTER=" "${tmpdir}/${env_rel}" \
  || fail "sample config missing LOG_FUNC_FILTER (${env_rel})"
grep -q "^#BLOCK_FUNC_FILTER=" "${tmpdir}/${env_rel}" \
  || fail "sample config missing BLOCK_FUNC_FILTER (${env_rel})"
grep -q "^#LOG_HIT_FILTER=" "${tmpdir}/${env_rel}" \
  || fail "sample config missing LOG_HIT_FILTER (${env_rel})"

# ---------------------------------------------------------------------------
# Conffiles: everything shipped under /etc must be registered with dpkg so
# that an upgrade never silently overwrites an operator-edited config (dpkg
# prompts, or keeps the local file and drops the packaged default as
# .dpkg-dist).
# ---------------------------------------------------------------------------
[[ -f "${tmpdir}/DEBIAN/conffiles" ]] \
  || fail "DEBIAN/conffiles missing — configs would be silently overwritten on upgrade"

conffiles_expected="$(LC_ALL=C sort <<EOF
/${ini_rel}
/${rules_rel}
/${whitelist_rel}
/${rot_rel}
/${f2b_rel}
EOF
)"
conffiles_actual="$(LC_ALL=C sort "${tmpdir}/DEBIAN/conffiles")"
[[ "$conffiles_actual" == "$conffiles_expected" ]] \
  || fail "DEBIAN/conffiles mismatch, got:
${conffiles_actual}
expected:
${conffiles_expected}"

while IFS= read -r cf; do
  [[ -f "${tmpdir}${cf}" ]] || fail "conffile registered but not shipped in payload: ${cf}"
done < "${tmpdir}/DEBIAN/conffiles"

# md5sums: dpkg records each conffile's shipped hash from this file so later
# upgrades can tell a pristine config from a locally edited one; `dpkg -V`
# relies on it too.  Every hash must match the payload.
[[ -f "${tmpdir}/DEBIAN/md5sums" ]] || fail "DEBIAN/md5sums missing"
while IFS= read -r line; do
  sum="${line%% *}"
  rel="${line#*  }"
  [[ -f "${tmpdir}${rel}" ]] || fail "md5sums lists absent file: ${rel}"
  actual_sum="$(md5sum "${tmpdir}${rel}" | awk '{print $1}')"
  [[ "$sum" == "$actual_sum" ]] || fail "md5 mismatch for ${rel}"
done < "${tmpdir}/DEBIAN/md5sums"

# notifier version: templated from guard.c's GUARD_VERSION at build time —
# no raw placeholder may survive and the embedded version must look like one
grep -q "@GUARD_VERSION@" "${tmpdir}/${npy_rel}" \
  && fail "raw @GUARD_VERSION@ left in ${npy_rel}"
grep -qE '^_RAW_VERSION = "[0-9][0-9A-Za-z.+~-]*"$' "${tmpdir}/${npy_rel}" \
  || fail "shipped ${npy_rel} does not carry the guard version string"

# ---------------------------------------------------------------------------
# Conffiles: everything shipped under /etc must be registered with dpkg so
# that an upgrade never silently overwrites an operator-edited config (dpkg
# prompts, or keeps the local file and drops the packaged default as
# .dpkg-dist).
# ---------------------------------------------------------------------------
[[ -f "${tmpdir}/DEBIAN/conffiles" ]] \
  || fail "DEBIAN/conffiles missing — configs would be silently overwritten on upgrade"

conffiles_expected="$(LC_ALL=C sort <<EOF
/${ini_rel}
/${rules_rel}
/${whitelist_rel}
/${rot_rel}
/${f2b_rel}
EOF
)"
conffiles_actual="$(LC_ALL=C sort "${tmpdir}/DEBIAN/conffiles")"
[[ "$conffiles_actual" == "$conffiles_expected" ]] \
  || fail "DEBIAN/conffiles mismatch, got:
${conffiles_actual}
expected:
${conffiles_expected}"

while IFS= read -r cf; do
  [[ -f "${tmpdir}${cf}" ]] || fail "conffile registered but not shipped in payload: ${cf}"
done < "${tmpdir}/DEBIAN/conffiles"

# md5sums: dpkg records each conffile's shipped hash from this file so later
# upgrades can tell a pristine config from a locally edited one; `dpkg -V`
# relies on it too.  Every hash must match the payload.
[[ -f "${tmpdir}/DEBIAN/md5sums" ]] || fail "DEBIAN/md5sums missing"
while IFS= read -r line; do
  sum="${line%% *}"
  rel="${line#*  }"
  [[ -f "${tmpdir}${rel}" ]] || fail "md5sums lists absent file: ${rel}"
  actual_sum="$(md5sum "${tmpdir}${rel}" | awk '{print $1}')"
  [[ "$sum" == "$actual_sum" ]] || fail "md5 mismatch for ${rel}"
done < "${tmpdir}/DEBIAN/md5sums"

if command -v sh >/dev/null 2>&1; then
  sh -n "${tmpdir}/${inst_rel}" || fail "install-notifier.sh has shell syntax errors"
fi
if command -v python3 >/dev/null 2>&1; then
  python3 -m py_compile "${tmpdir}/${npy_rel}" || fail "shipped guard-notifier.py does not compile"
fi
if command -v systemd-analyze >/dev/null 2>&1; then
  # systemd-analyze verify tolerates the (intentionally absent) notifier.env
  # target because the unit uses the '-' EnvironmentFile prefix.
  if ! out="$(systemd-analyze verify "${tmpdir}/${svc_rel}" 2>&1)"; then
    printf '%s\n' "$out" >&2
    fail "systemd unit failed verification (${svc_rel})"
  fi
fi

printf 'OK: %s %s (%s) Depends=%s\n' "$pkg" "$pkg_ver" "$arch" "$deps"
printf 'PHP=%s ABI=%s\n' "$php_full" "$abi"
printf 'Files: %s, %s, %s, %s, %s, %s\n' "$so_rel" "$ini_rel" "$rules_rel" "$whitelist_rel" "$rot_rel" "$f2b_rel"
printf 'Notifier (opt-in material): %s, %s, %s, %s\n' "$npy_rel" "$env_rel" "$svc_rel" "$inst_rel"
