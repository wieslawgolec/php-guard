#!/usr/bin/env bash
set -euo pipefail
# tests/php-source-helper.sh — offline checks of tools/build-php-source.sh.
#
# Everything network- and compiler-shaped is stubbed through a private
# PATH (curl, git, make, bison, autoconf, re2c and the installed
# php/php-config/phpize), so the orchestrating logic is exercised without
# a real PHP build:
#   - argument validation
#   - idempotence: a matching prefix short-circuits without any download
#   - the release-tarball flow: release JSON lookup, sha256 verification,
#     ZEND_MODULE_API_NO extraction, per-branch configure flags
#     (--without-pear / --enable-zts / --enable-maintainer-zts),
#     the Debian-style EXTENSION_DIR override, make install and the
#     post-install sanity checks
#   - sha256 mismatch aborts the build
#   - the 8.7 (git master) flow: git clone, host-toolchain checks,
#     buildconf, and no toolchain source-builds when the host tools are
#     already sufficient
#   - the 8.7 flow without a PHP >= 8.1 (a bare ubuntu:20.04 container):
#     a bootstrap PHP 8.6 is built by re-invoking the script — through
#     bash, on a deliberately non-executable copy, which is how the file
#     is checked out (git mode 100644) and how CI runs it

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
script="$repo/tools/build-php-source.sh"

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
bin="$tmp/bin"
mkdir -p "$bin"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS [$1]"; }

# ---------------------------------------------------------------------------
# Shared stubs
# ---------------------------------------------------------------------------
cat > "$bin/php" <<'EOF'
#!/usr/bin/env bash
# The stub reports different versions depending on how it is invoked: as
# an *installed* PHP it reports STUB_INSTALLED_VERSION for the copy under
# $STUB_PREFIX/bin (created by the make stub) and STUB_BOOTSTRAP_VERSION
# for the one under $STUB_BOOTSTRAP_PREFIX/bin (the bootstrap PHP 8.6 of
# the 8.7 flow); as a *host* PHP on PATH (e.g. the gen_stub.php runner for
# 8.7) it reports STUB_PHP_VERSION.
case "$0" in
  "${STUB_BOOTSTRAP_PREFIX:-/no/such}/bin/php") ver="${STUB_BOOTSTRAP_VERSION:-8.6.9}" ;;
  "${STUB_PREFIX:-/no/such}/bin/php") ver="${STUB_INSTALLED_VERSION:-8.7-dev}" ;;
  *) ver="${STUB_PHP_VERSION:-8.6.9}" ;;
esac
case "${1:-}" in
  -v)
    echo "PHP $ver (cli) (built: stub) ($([ "${STUB_PHP_ZTS:-0}" = 1 ] && echo ZTS || echo NTS))"
    ;;
  -m)
    printf 'Core\nposix\npcntl\nstandard\n'
    ;;
  -r)
    code="$2"
    zts="${STUB_PHP_ZTS:-0}"
    case "$code" in
      # idempotence probes (ternary form)
      'exit(PHP_ZTS ? 0 : 1);') [ "$zts" = 1 ] && exit 0 || exit 1 ;;
      'exit(PHP_ZTS ? 1 : 0);') [ "$zts" = 0 ] && exit 0 || exit 1 ;;
      # post-install sanity probes
      'PHP_ZTS or exit(1);')  [ "$zts" = 1 ] && exit 0 || exit 1 ;;
      'PHP_ZTS and exit(1);') [ "$zts" = 1 ] && exit 1 || exit 0 ;;
      # 8.7 host-php probe (gen_stub.php runner)
      'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')
        echo "${STUB_PHP_VERSION:-8.3.16}" | cut -d. -f1-2 ;;
      *) exit 0 ;;
    esac
    ;;
  *) exit 0 ;;
esac
EOF

cat > "$bin/php-config" <<'EOF'
#!/usr/bin/env bash
# Same installed/host split as the php stub (plus the per-prefix extension
# dir): the copy under $STUB_PREFIX reports STUB_INSTALLED_VERSION /
# STUB_EXT_DIR, the bootstrap copy STUB_BOOTSTRAP_VERSION /
# STUB_BOOTSTRAP_EXT_DIR, a host copy STUB_PHP_VERSION / STUB_EXT_DIR.
case "$0" in
  "${STUB_BOOTSTRAP_PREFIX:-/no/such}/bin/php-config")
    ver="${STUB_BOOTSTRAP_VERSION:-8.6.9}"; ext="${STUB_BOOTSTRAP_EXT_DIR:-/usr/lib/php/20261112}" ;;
  "${STUB_PREFIX:-/no/such}/bin/php-config")
    ver="${STUB_INSTALLED_VERSION:-8.7-dev}"; ext="${STUB_EXT_DIR:-/usr/lib/php/20261112}" ;;
  *) ver="${STUB_PHP_VERSION:-8.6.9}"; ext="${STUB_EXT_DIR:-/usr/lib/php/20261112}" ;;
esac
case "${1:-}" in
  --version) echo "$ver" ;;
  --extension-dir) echo "$ext" ;;
  *) exit 0 ;;
esac
EOF

printf '#!/usr/bin/env bash\nexit 0\n' > "$bin/phpize"
chmod +x "$bin/php" "$bin/php-config" "$bin/phpize"

# ---------------------------------------------------------------------------
# 1. Argument validation
# ---------------------------------------------------------------------------
rc=0; bash "$script" >"$tmp/o" 2>"$tmp/e" || rc=$?
[ "$rc" -eq 1 ] || fail "missing version: rc=$rc, want 1"
grep -Fq "expected a PHP version argument" "$tmp/e" || fail "missing version diagnostic"

rc=0; bash "$script" 9.9 >"$tmp/o" 2>"$tmp/e" || rc=$?
[ "$rc" -eq 1 ] || fail "unsupported branch: rc=$rc, want 1"
grep -Fq "unsupported PHP branch '9.9'" "$tmp/e" || fail "unsupported branch diagnostic"

rc=0; bash "$script" 8.6 --jobs abc >"$tmp/o" 2>"$tmp/e" || rc=$?
[ "$rc" -eq 1 ] || fail "bad --jobs: rc=$rc, want 1"
pass "argument validation"

# ---------------------------------------------------------------------------
# 2. Idempotence: a matching prefix exits 0 without any download.
#    The curl stub hard-fails — it must not even be called.
# ---------------------------------------------------------------------------
printf '#!/usr/bin/env bash\necho "curl stub must not be called: $*" >&2\nexit 99\n' > "$bin/curl"
chmod +x "$bin/curl"

cat > "$bin/make" <<'EOF'
#!/usr/bin/env bash
echo "make stub must not be called in the idempotence check: $*" >&2
exit 99
EOF
chmod +x "$bin/make"

PREFIX="$tmp/installed/8.6"
mkdir -p "$PREFIX/bin" "$PREFIX/lib"
cp "$bin/php" "$bin/php-config" "$bin/phpize" "$PREFIX/bin/"
: > "$PREFIX/lib/php.ini"

export PATH="$bin:$PATH" STUB_PHP_VERSION=8.6.9 STUB_EXT_DIR=/usr/lib/php/20261112

out="$(bash "$script" 8.6 --prefix "$PREFIX" 2>&1)"
grep -Fq "already installed at $PREFIX" <<<"$out" || fail "idempotence message missing: $out"
grep -Fq "extension dir: /usr/lib/php/20261112" <<<"$out" || fail "idempotence extension dir"
pass "idempotence (NTS)"

# A prefix whose php-config reports the wrong branch must NOT short-circuit:
# the run proceeds to the download, which the curl stub refuses (its
# message on stderr proves the stale prefix did not win).
STUB_PHP_VERSION=7.4.33
rc=0; bash "$script" 8.6 --prefix "$PREFIX" >"$tmp/o" 2>"$tmp/e" || rc=$?
[ "$rc" -eq 1 ] || fail "stale prefix not detected: rc=$rc, want 1 (die after stubbed download)"
grep -Fq "curl stub must not be called" "$tmp/e" || fail "stale prefix started a download"
STUB_PHP_VERSION=8.6.9
pass "idempotence rejects stale/mismatched prefix"

# ---------------------------------------------------------------------------
# 3. Full release-tarball flow with stubs
# ---------------------------------------------------------------------------
cat > "$bin/curl" <<'EOF'
#!/usr/bin/env bash
# Minimal curl stub: understands -o <file> <url> and plain <url>, and
# serves the JSON index / the tarball by URL pattern.
args=("$@")
n=${#args[@]}
url="${args[$((n - 1))]}"
out=""
for ((i = 0; i < n; i++)); do
  [ "${args[$i]}" = "-o" ] && out="${args[$((i + 1))]}"
done
content() {
  case "$url" in
    *"releases/index.php?json&version="*) cat "$STUB_JSON_FILE" ;;
    *"/distributions/$STUB_TARBALL_NAME") cat "$STUB_TARBALL" ;;
    *) echo "curl stub: unexpected URL: $url" >&2; exit 99 ;;
  esac
}
if [ -n "$out" ]; then
  content > "$out"
else
  content
fi
EOF
chmod +x "$bin/curl"

# make stub: "make -jN" records the build, "make install" populates
# $STUB_PREFIX/bin with the php/php-config/phpize stubs and $STUB_PREFIX/lib
# with the ini files (the script's idempotence check requires php.ini).
# In the 8.7 bootstrap flow two builds happen in one run: the bootstrap
# PHP 8.6 from its release tarball (<workdir>/php-<ver>) and master from
# the git clone (<workdir>/php-src); each install is routed to its prefix.
cat > "$bin/make" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "install" ]; then
  case "$PWD" in
    */php-src) prefix="$STUB_PREFIX" ;;
    *) prefix="${STUB_BOOTSTRAP_PREFIX:-$STUB_PREFIX}" ;;
  esac
  mkdir -p "$prefix/bin" "$prefix/lib"
  cp "$STUB_BIN_DIR/php" "$prefix/bin/php"
  cp "$STUB_BIN_DIR/php-config" "$prefix/bin/php-config"
  cp "$STUB_BIN_DIR/phpize" "$prefix/bin/phpize"
  : > "$prefix/lib/php.ini"
  : > "$prefix/lib/php.ini-development"
  : > "$prefix/lib/php.ini-production"
fi
exit 0
EOF
chmod +x "$bin/make"

STUB_BIN_DIR="$bin"
export STUB_BIN_DIR

# Build a fake source tree + tarball for a given release version.  The
# configure stub records its arguments and the EXTENSION_DIR it was
# passed, and answers --help according to the variant:
#   legacy  — PHP 7.x: --enable-maintainer-zts and --without-pear
#   modern  — PHP 8.0: --enable-zts and --without-pear
#   newer   — PHP 8.1+: --enable-zts, no --without-pear
make_fake_source() {
  local variant="$1" ver="$2" abi="$3" root="$4"
  mkdir -p "$root/php-$ver/Zend"
  printf '#define ZEND_MODULE_API_NO %s\n' "$abi" > "$root/php-$ver/Zend/zend_modules.h"
  : > "$root/php-$ver/php.ini-production"
  : > "$root/php-$ver/php.ini-development"
  cat > "$root/php-$ver/configure" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "--help" ]; then
  case "$variant" in
    legacy)  echo "--enable-maintainer-zts"; echo "--without-pear" ;;
    modern)  echo "--enable-zts";            echo "--without-pear" ;;
    newer)   echo "--enable-zts" ;;
  esac
  exit 0
fi
{
  echo "EXTENSION_DIR=\$EXTENSION_DIR"
  printf 'ARG %s\n' "\$@"
} >> "\$STUB_CONFIGURE_LOG"
exit 0
EOF
  chmod +x "$root/php-$ver/configure"
}

run_flow() {
  # run_flow <branch> <fake-release> <abi> <variant> <extra-args...> —
  # leaves the configure log in $cfg_log and the script output in $out.
  local branch="$1" ver="$2" abi="$3" variant="$4"; shift 4
  local src_root="$tmp/src-$ver"
  rm -rf -- "$src_root" "$tmp/php-$ver.tar.gz"
  mkdir -p "$src_root"
  make_fake_source "$variant" "$ver" "$abi" "$src_root"
  tar -czf "$tmp/php-$ver.tar.gz" -C "$src_root" "php-$ver"
  local sha
  sha="$(sha256sum "$tmp/php-$ver.tar.gz" | awk '{print $1}')"
  printf '{"version":"%s","source":[{"filename":"php-%s.tar.gz","sha256":"%s"}]}\n' \
    "$ver" "$ver" "$sha" > "$tmp/json-$ver"
  export STUB_JSON_FILE="$tmp/json-$ver" STUB_TARBALL="$tmp/php-$ver.tar.gz" \
         STUB_TARBALL_NAME="php-$ver.tar.gz"
  export STUB_PREFIX="$PREFIX2"
  export STUB_INSTALLED_VERSION="$ver"
  cfg_log="$tmp/configure-$ver.log"
  : > "$cfg_log"
  export STUB_CONFIGURE_LOG="$cfg_log"
  out="$(bash "$script" "$branch" --prefix "$PREFIX2" "$@" 2>&1)" && rc=0 || rc=$?
}

PREFIX2="$tmp/built"

# --- NTS build, modern help (PHP 8.0-style flags) -------------------------
rm -rf "$PREFIX2"
STUB_EXT_DIR=/usr/lib/php/20261112
export STUB_EXT_DIR STUB_PHP_ZTS=0 STUB_PHP_VERSION=8.6.9
run_flow 8.6 8.6.9 20261112 modern
[ "$rc" -eq 0 ] || fail "NTS modern flow rc=$rc: $out"
grep -Fq "EXTENSION_DIR=/usr/lib/php/20261112" "$cfg_log" || fail "EXTENSION_DIR not overridden: $(cat "$cfg_log")"
grep -Fq -- "--without-pear" "$cfg_log" || fail "--without-pear missing for modern variant"
grep -Fq -- "--enable-zts" "$cfg_log" && fail "--enable-zts passed to an NTS build"
grep -Fq -- "--disable-all" "$cfg_log" || fail "--disable-all missing"
grep -Fq -- "--enable-posix" "$cfg_log" || fail "--enable-posix missing"
grep -Fq -- "--enable-pcntl" "$cfg_log" || fail "--enable-pcntl missing"
grep -Fq "OK: PHP 8.6 NTS installed at $PREFIX2" <<<"$out" || fail "NTS success line missing: $out"
[ -x "$PREFIX2/bin/php" ] || fail "make install did not populate the prefix"
grep -Fq "extension dir is /usr/lib/php/20261112" <<<"$out" || fail "extension dir summary missing"
pass "release flow: NTS + modern flags + EXTENSION_DIR"

# --- ZTS build, legacy help (PHP 7.x-style flags) --------------------------
rm -rf "$PREFIX2"
STUB_PHP_VERSION=7.4.33
STUB_EXT_DIR=/usr/lib/php/20190902-zts
export STUB_PHP_VERSION STUB_EXT_DIR STUB_PHP_ZTS=1
run_flow 7.4 7.4.33 20190902 legacy --zts
[ "$rc" -eq 0 ] || fail "ZTS legacy flow rc=$rc: $out"
grep -Fq "EXTENSION_DIR=/usr/lib/php/20190902-zts" "$cfg_log" || fail "ZTS EXTENSION_DIR wrong: $(cat "$cfg_log")"
grep -Fq -- "--enable-maintainer-zts" "$cfg_log" || fail "--enable-maintainer-zts missing for legacy variant"
grep -Fq -- "--enable-zts " "$cfg_log" && fail "--enable-zts passed to a legacy variant"
grep -Fq "OK: PHP 7.4 ZTS installed at $PREFIX2" <<<"$out" || fail "ZTS success line missing: $out"
pass "release flow: ZTS + legacy flags + -zts extension dir"

# --- newer help (8.1+): no --without-pear -----------------------------------
rm -rf "$PREFIX2"
STUB_PHP_VERSION=8.3.38
STUB_EXT_DIR=/usr/lib/php/20230831
export STUB_PHP_VERSION STUB_EXT_DIR STUB_PHP_ZTS=0
run_flow 8.3 8.3.38 20230831 newer
[ "$rc" -eq 0 ] || fail "NTS newer flow rc=$rc: $out"
grep -Fq -- "--without-pear" "$cfg_log" && fail "--without-pear passed to an 8.1+ style branch"
grep -Fq -- "--enable-zts" "$cfg_log" && fail "--enable-zts passed to an NTS build"
pass "release flow: 8.1+ flags (no --without-pear)"

# --- sha256 mismatch aborts -------------------------------------------------
printf '{"version":"8.3.38","source":[{"filename":"php-8.3.38.tar.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}\n' \
  > "$tmp/json-bad"
export STUB_JSON_FILE="$tmp/json-bad"
export STUB_TARBALL_NAME="php-8.3.38.tar.gz"
export STUB_CONFIGURE_LOG="$tmp/cfg-should-not-run.log"
: > "$STUB_CONFIGURE_LOG"
rm -rf "$PREFIX2"
out="$(bash "$script" 8.3 --prefix "$PREFIX2" 2>&1)" && rc=0 || rc=$?
[ "$rc" -eq 1 ] || fail "sha256 mismatch rc=$rc, want 1: $out"
grep -Fq "sha256 mismatch" <<<"$out" || fail "sha256 mismatch diagnostic missing"
[ ! -s "$STUB_CONFIGURE_LOG" ] || fail "configure ran despite a sha256 mismatch"
pass "sha256 mismatch aborts before configure"

# ---------------------------------------------------------------------------
# 4. The 8.7 (git master) flow with a sufficient host toolchain
# ---------------------------------------------------------------------------
cat > "$bin/git" <<'EOF'
#!/usr/bin/env bash
# git clone --depth 1 https://github.com/php/php-src.git <dir>
if [ "$1" = "clone" ]; then
  dir="${*: -1}"
  mkdir -p "$dir/Zend" "$dir/deps"
  printf '#define ZEND_MODULE_API_NO %s\n' "${STUB_MASTER_ABI:-20261113}" > "$dir/Zend/zend_modules.h"
  : > "$dir/php.ini-production"
  : > "$dir/php.ini-development"
  cat > "$dir/configure" <<'CFG'
#!/usr/bin/env bash
if [ "${1:-}" = "--help" ]; then
  echo "--enable-zts"
  exit 0
fi
{ echo "EXTENSION_DIR=$EXTENSION_DIR"; printf 'ARG %s\n' "$@"; } >> "$STUB_CONFIGURE_LOG"
exit 0
CFG
  chmod +x "$dir/configure"
  cat > "$dir/buildconf" <<'BC'
#!/usr/bin/env bash
echo "buildconf ran with: $*" >> "$STUB_BUILDCONF_LOG"
exit 0
BC
  chmod +x "$dir/buildconf"
  exit 0
fi
exit 0
EOF
chmod +x "$bin/git"

# Host toolchain stubs: bison 3.5.1 (>= 3.0), autoconf 2.72 (>= 2.71),
# re2c 1.3 (focal's package version — the lowest the 8.7 rows rely on
# when they apt-install it; master needs >= 1.0.3) and a host PHP 8.3 for
# gen_stub.php — everything sufficient, so no toolchain source-builds may
# happen (the curl stub would fail those).
printf '#!/usr/bin/env bash\necho "bison (GNU Bison) 3.5.1"\n' > "$bin/bison"
printf '#!/usr/bin/env bash\necho "autoconf (GNU Autoconf) 2.72"\n' > "$bin/autoconf"
printf '#!/usr/bin/env bash\necho "re2c 1.3"\n' > "$bin/re2c"
chmod +x "$bin/bison" "$bin/autoconf" "$bin/re2c"

export STUB_PHP_VERSION=8.3.16 STUB_EXT_DIR=/usr/lib/php/20230831 STUB_PHP_ZTS=0
export STUB_INSTALLED_VERSION=8.7.0-dev
export STUB_BUILDCONF_LOG="$tmp/buildconf.log"
: > "$STUB_BUILDCONF_LOG"
export STUB_CONFIGURE_LOG="$tmp/cfg-87.log"
: > "$STUB_CONFIGURE_LOG"
rm -rf "$PREFIX2"
STUB_EXT_DIR=/usr/lib/php/20261113
export STUB_EXT_DIR
out="$(bash "$script" 8.7 --prefix "$PREFIX2" 2>&1)" && rc=0 || rc=$?
[ "$rc" -eq 0 ] || fail "8.7 flow rc=$rc: $out"
grep -Fq -- "--force" "$STUB_BUILDCONF_LOG" || fail "buildconf --force not invoked"
grep -Fq "EXTENSION_DIR=/usr/lib/php/20261113" "$STUB_CONFIGURE_LOG" || fail "8.7 EXTENSION_DIR wrong"
grep -Fq "Using host PHP 8.3 for gen_stub.php" <<<"$out" || fail "host php detection missing: $out"
grep -Fq "OK: PHP 8.7 NTS installed at $PREFIX2" <<<"$out" || fail "8.7 success line missing: $out"
pass "8.7 flow: git clone + buildconf + host toolchain reused"

# --- 8.7 with NO host PHP: the bootstrap PHP 8.6 ---------------------------
# This is the branch a bare ubuntu:20.04 container takes (no PHP binary on
# PATH): the script must re-invoke ITSELF for 8.6 — through bash, exactly
# like CI does, since the file is checked out non-executable (git mode
# 100644) — and then finish the 8.7 build with that PHP on PATH.  The
# script is run from a deliberately non-executable copy: a bare "$0"
# self-invocation dies here with "Permission denied" (exit 126), the CI
# failure this guards against.
mkdir -p "$tmp/nx/tools"
cp "$script" "$tmp/nx/tools/build-php-source.sh"
chmod 644 "$tmp/nx/tools/build-php-source.sh"

# A release-8.6 tarball for the bootstrap build (served by the curl stub).
boot_root="$tmp/src-boot-8.6"
rm -rf -- "$boot_root" "$tmp/php-8.6.9.tar.gz"
mkdir -p "$boot_root"
make_fake_source modern 8.6.9 20261112 "$boot_root"
tar -czf "$tmp/php-8.6.9.tar.gz" -C "$boot_root" "php-8.6.9"
printf '{"version":"8.6.9","source":[{"filename":"php-8.6.9.tar.gz","sha256":"%s"}]}\n' \
  "$(sha256sum "$tmp/php-8.6.9.tar.gz" | awk '{print $1}')" > "$tmp/json-boot"
export STUB_JSON_FILE="$tmp/json-boot" STUB_TARBALL="$tmp/php-8.6.9.tar.gz" \
       STUB_TARBALL_NAME="php-8.6.9.tar.gz"

BOOT="$PREFIX2/deps/bootstrap-php"
rm -rf "$PREFIX2"
export STUB_PREFIX="$PREFIX2" STUB_INSTALLED_VERSION=8.7.0-dev STUB_EXT_DIR=/usr/lib/php/20261113
export STUB_BOOTSTRAP_PREFIX="$BOOT" STUB_BOOTSTRAP_VERSION=8.6.9 \
       STUB_BOOTSTRAP_EXT_DIR=/usr/lib/php/20261112
# The stub php on PATH now reports 8.0 — below the 8.1 floor, so the
# bootstrap branch is taken.  The stub must STAY on PATH (rather than
# being removed): it shadows any real PHP the runner may have — e.g.
# setup-php's on the hosted rows — which a "no php anywhere" simulation
# would otherwise expose (that is exactly what CI caught there).
export STUB_PHP_VERSION=8.0.27 STUB_PHP_ZTS=0
: > "$STUB_BUILDCONF_LOG"

out="$(bash "$tmp/nx/tools/build-php-source.sh" 8.7 --prefix "$PREFIX2" 2>&1)" && rc=0 || rc=$?
unset STUB_BOOTSTRAP_PREFIX STUB_BOOTSTRAP_VERSION STUB_BOOTSTRAP_EXT_DIR
STUB_PHP_VERSION=8.3.16

[ "$rc" -eq 0 ] || fail "8.7 bootstrap flow rc=$rc: $out"
grep -Fq "No host PHP >= 8.1 found: building bootstrap PHP 8.6 first" <<<"$out" || fail "bootstrap decision missing: $out"
grep -Fq "Permission denied" <<<"$out" && fail "bootstrap re-invoked the script directly instead of via bash: $out"
grep -Fq "bootstrap PHP build requested inside a bootstrap PHP build" <<<"$out" \
  && fail "recursion guard tripped on the first bootstrap level: $out"
grep -Fq "OK: PHP 8.6 NTS installed at $BOOT" <<<"$out" || fail "bootstrap PHP 8.6 not built: $out"
[ -x "$BOOT/bin/php" ] || fail "bootstrap prefix not populated by make install"
grep -Fq "Using host PHP" <<<"$out" && fail "took the host-PHP branch although the stub reports 8.0: $out"
grep -Fq -- "--force" "$STUB_BUILDCONF_LOG" || fail "buildconf --force not invoked after the bootstrap"
grep -Fq "OK: PHP 8.7 NTS installed at $PREFIX2" <<<"$out" || fail "8.7 success line missing after bootstrap: $out"
[ -x "$PREFIX2/bin/php" ] || fail "8.7 prefix not populated"
pass "8.7 flow: host PHP below 8.1 -> bootstrap PHP 8.6 via bash re-invocation of a non-executable script"

# A stale host toolchain must trigger the toolchain source-builds — the
# curl stub refuses the autoconf download, and build_dep turns that into
# a hard failure with the build log streamed to stderr.
printf '#!/usr/bin/env bash\necho "autoconf (GNU Autoconf) 2.69"\n' > "$bin/autoconf"
chmod +x "$bin/autoconf"
rm -rf "$PREFIX2"
out="$(bash "$script" 8.7 --prefix "$PREFIX2" 2>&1)" && rc=0 || rc=$?
[ "$rc" -eq 1 ] || fail "old autoconf not detected: rc=$rc, want 1 (build_dep dies on the refused download)"
grep -Fq "Building autoconf from source" <<<"$out" || fail "autoconf source-build not triggered"
grep -Fq "failed to build autoconf" <<<"$out" || fail "autoconf failure not reported"
pass "8.7 flow: insufficient autoconf triggers the source build"

# A MISSING tool must not kill the script (the `set -e` trap inside
# command substitution) — it must trigger the source-build fallback the
# same way a too-old one does.  re2c is removed from PATH entirely.
rm -f "$bin/autoconf"
printf '#!/usr/bin/env bash\necho "autoconf (GNU Autoconf) 2.72"\n' > "$bin/autoconf"
chmod +x "$bin/autoconf"
rm -f "$bin/re2c"
rm -rf "$PREFIX2"
out="$(bash "$script" 8.7 --prefix "$PREFIX2" 2>&1)" && rc=0 || rc=$?
[ "$rc" -eq 1 ] || fail "missing re2c not handled: rc=$rc, want 1 (build_dep dies on the refused download)"
grep -Fq "Building re2c from source" <<<"$out" || fail "re2c source-build not triggered for a missing tool"
grep -Fq "failed to build re2c" <<<"$out" || fail "re2c failure not reported"
pass "8.7 flow: missing re2c triggers the source build"

echo "All build-php-source helper checks passed."
