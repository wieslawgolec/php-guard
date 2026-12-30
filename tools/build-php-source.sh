#!/usr/bin/env bash
# tools/build-php-source.sh — build PHP from source for Ubuntu 20.04 (focal).
#
# Why this script exists
# ----------------------
# Ubuntu 20.04 (focal) is still a supported php-guard target, but nothing
# publishes PHP for it anymore:
#
#   - GitHub's ubuntu-20.04 hosted runner image was retired in 2025, and
#     shivammathur/setup-php dropped focal support in v2.33.0, so the CI
#     rows for 20.04 have no setup-php to install PHP from.
#   - The ondrej/php PPA (and its packages.sury.org successor) stopped
#     publishing for focal in June 2025, so apt cannot provide modern PHP
#     on focal either.
#
# This script closes both gaps: it builds any supported PHP branch
# (7.0 - 8.7) from the official php.net sources with a Debian-style
# extension directory — /usr/lib/php/<ZEND_MODULE_API_NO> for NTS builds
# and /usr/lib/php/<ZEND_MODULE_API_NO>-zts for ZTS builds — the exact
# layout the phpX.Y-guard packages install guard.so into.  The ABI number
# is read from the extracted source (Zend/zend_modules.h), so it always
# matches the PHP that was just built, without a hardcoded table.
#
# Usage
# -----
#   tools/build-php-source.sh <X.Y> [options]
#
#     X.Y          PHP branch: 7.0 ... 8.6 (latest patch release from
#                  php.net) or 8.7 (current git master)
#     --zts        build a thread-safe PHP (NTS by default)
#     --prefix DIR install prefix (default /usr/local/php/<X.Y>[-zts])
#     --jobs N     make parallelism (default: nproc)
#     --keep-src   keep the extracted source directory (deleted by default)
#
# What is built
# -------------
# A minimal CLI PHP sufficient for the guard test suite and for packaging
# the extension: Core, standard, date, pcre, hash, json, random,
# Reflection, SPL — plus posix and pcntl, which the tests exercise.  PEAR,
# libxml, the xml extensions, openssl etc. are disabled (--disable-all),
# which also removes their build-time library dependencies.
#
# PHP 8.7 (git master) needs a bootstrapped toolchain; the script sets it
# up automatically when the system versions are insufficient:
#   - autoconf >= 2.71  (focal ships 2.69 -> autoconf 2.72 is built from
#     source into <prefix>/deps)
#   - re2c >= 1.0.3    (focal ships 1.3, which is enough — the CI rows
#     apt-install it; only a missing/older re2c is built from source into
#     <prefix>/deps)
#   - bison >= 3.0     (must be installed on the host; focal's 3.5.1 is
#     fine)
#   - a host PHP >= 8.1 on PATH to run gen_stub.php (a bootstrap PHP 8.6
#     is built with this very script when none is found)
#
# Caching / idempotence
# ---------------------
# The script is idempotent: when $PREFIX/bin/php already exists and
# matches the requested branch and thread-safety (and its php-config
# reports the Debian-style extension dir), it exits 0 without
# rebuilding.  The CI workflows restore/save $PREFIX with actions/cache
# to skip the ~10 minute rebuild on warm runs.
#
# Requirements: bash, curl, tar, sha256sum, make, a C compiler, python3
# (to read php.net's release JSON), git (only for 8.7).
set -euo pipefail

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# Absolute path of this script, resolved once.  The 8.7 flow re-invokes it
# for the bootstrap PHP build — always through bash (the file is committed
# as 100644, i.e. NOT executable, exactly as CI runs it: `bash
# tools/build-php-source.sh`), so a bare "$0" would die with "Permission
# denied"; and by absolute path, so the re-invocation does not depend on
# the caller's working directory.
SELF="$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/$(basename -- "${BASH_SOURCE[0]}")"

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
ZTS=0
KEEP_SRC=0
JOBS="$(nproc 2>/dev/null || echo 2)"
PREFIX=""
PHP_VER=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zts) ZTS=1 ;;
    --prefix)
      [[ $# -ge 2 ]] || die "--prefix needs a value"
      PREFIX="$2"; shift ;;
    --jobs)
      [[ $# -ge 2 ]] || die "--jobs needs a value"
      JOBS="$2"; shift ;;
    --keep-src) KEEP_SRC=1 ;;
    -h|--help)
      awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print } NR > 1 && !/^#/ { exit }' "${BASH_SOURCE[0]}"
      exit 0 ;;
    *) PHP_VER="$1" ;;
  esac
  shift
done

[[ -n "$PHP_VER" ]] || die "expected a PHP version argument (X.Y), e.g. tools/build-php-source.sh 8.6"
[[ "$PHP_VER" =~ ^[0-9]+\.[0-9]+$ ]] || die "invalid PHP version '$PHP_VER' (expected X.Y)"
case "$PHP_VER" in
  7.0|7.1|7.2|7.3|7.4|8.0|8.1|8.2|8.3|8.4|8.5|8.6|8.7) ;;
  *) die "unsupported PHP branch '$PHP_VER' (supported: 7.0 - 8.7)" ;;
esac
[[ "$JOBS" =~ ^[0-9]+$ ]] || die "--jobs must be a number"

: "${PREFIX:=/usr/local/php/${PHP_VER}$([[ $ZTS -eq 1 ]] && printf -- '-zts')}"
EXT_SUFFIX=""
[[ $ZTS -eq 1 ]] && EXT_SUFFIX="-zts"

# ---------------------------------------------------------------------------
# Idempotence: a prefix that already holds the requested PHP (matching
# version, threading mode and a Debian-style extension dir) means nothing
# left to do.  This is how the CI rows reuse a restored build cache.
# ---------------------------------------------------------------------------
already_installed() {
  [[ -x "$PREFIX/bin/php" && -x "$PREFIX/bin/php-config" && -x "$PREFIX/bin/phpize" ]] || return 1
  # The ini must be there too: a prefix restored from a cache that
  # predates the php.ini installation is rebuilt instead of reused.
  [[ -f "$PREFIX/lib/php.ini" ]] || return 1
  local v ext_dir
  v="$("$PREFIX/bin/php-config" --version 2>/dev/null || true)"
  [[ "$v" == "${PHP_VER}."* ]] || return 1
  ext_dir="$("$PREFIX/bin/php-config" --extension-dir 2>/dev/null || true)"
  [[ "$ext_dir" == /usr/lib/php/* ]] || return 1
  if [[ $ZTS -eq 1 ]]; then
    [[ "$ext_dir" == *-zts ]] || return 1
    "$PREFIX/bin/php" -r 'exit(PHP_ZTS ? 0 : 1);' 2>/dev/null || return 1
  else
    [[ "$ext_dir" != *-zts ]] || return 1
    "$PREFIX/bin/php" -r 'exit(PHP_ZTS ? 1 : 0);' 2>/dev/null || return 1
  fi
}

if already_installed; then
  echo "PHP ${PHP_VER} $( [[ $ZTS -eq 1 ]] && echo 'ZTS' || echo 'NTS' ) is already installed at ${PREFIX}"
  echo "extension dir: $("$PREFIX/bin/php-config" --extension-dir)"
  exit 0
fi

for cmd in curl tar sha256sum make python3; do
  command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd (install it and retry)"
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/php-src-${PHP_VER}.XXXXXX")"
cleanup() { [[ $KEEP_SRC -eq 1 ]] || rm -rf -- "$WORK"; }
trap cleanup EXIT

mkdir -p -- "$PREFIX"

# ---------------------------------------------------------------------------
# Fetch the source
# ---------------------------------------------------------------------------
if [[ "$PHP_VER" == "8.7" ]]; then
  # 8.7 = current git master: there is no release tarball.  The bootstrap
  # requirements are assembled below, then buildconf regenerates
  # ./configure inside the checkout.
  command -v git >/dev/null 2>&1 || die "git is required to build PHP 8.7 (git master)"
  echo "=== Fetching php-src git master (PHP ${PHP_VER}) ==="
  git clone --depth 1 https://github.com/php/php-src.git "$WORK/php-src"
  SRC_DIR="$WORK/php-src"
else
  # 7.0 - 8.6: latest patch release of the branch from php.net.  The
  # releases JSON gives the exact filename and its sha256, so the download
  # is integrity-checked without hardcoding patch versions here.
  echo "=== Resolving the latest PHP ${PHP_VER} release via www.php.net ==="
  rel_json="$(curl -fsSL --retry 3 "https://www.php.net/releases/index.php?json&version=${PHP_VER}")" \
    || die "could not fetch the php.net release index for PHP ${PHP_VER}"
  rel_info="$(python3 - "$rel_json" <<'PY' 2>&1
import json, sys
try:
    d = json.loads(sys.argv[1])
except ValueError as e:
    sys.exit("release index is not valid JSON: %s" % e)
version = d.get("version")
if not version:
    sys.exit("no release found in the php.net release index")
for entry in d.get("source", []):
    filename = entry.get("filename", "")
    if filename.endswith(".tar.gz") and entry.get("sha256"):
        print(version, filename, entry["sha256"])
        sys.exit(0)
sys.exit("no sha256-checked .tar.gz source in the php.net release index")
PY
  )" || die "could not parse the php.net release index for PHP ${PHP_VER}: ${rel_info:-empty response}"

  read -r REL_VERSION REL_FILE REL_SHA256 <<<"$rel_info"
  [[ "$REL_FILE" == "php-${REL_VERSION}.tar.gz" ]] \
    || die "unexpected source filename '$REL_FILE' for PHP ${REL_VERSION}"
  echo "Latest release on the ${PHP_VER} branch: PHP ${REL_VERSION}"

  TARBALL_URL="https://www.php.net/distributions/${REL_FILE}"
  echo "=== Downloading ${TARBALL_URL} ==="
  curl -fsSL --retry 3 -o "$WORK/$REL_FILE" "$TARBALL_URL" \
    || die "could not download ${TARBALL_URL}"

  echo "=== Verifying sha256 ==="
  echo "${REL_SHA256}  $WORK/$REL_FILE" | sha256sum --check --quiet \
    || die "sha256 mismatch for $REL_FILE"

  tar -xzf "$WORK/$REL_FILE" -C "$WORK"
  SRC_DIR="$WORK/php-${REL_VERSION}"
  [[ -d "$SRC_DIR" ]] || die "could not locate the extracted source directory"
fi

# ---------------------------------------------------------------------------
# The Debian-style extension directory: /usr/lib/php/<ABI>[-zts].  The ABI
# comes from the source itself (ZEND_MODULE_API_NO), which keeps the
# phpX.Y-guard packages in sync with the PHP they were built against —
# the same convention as the Ubuntu/sury PHP packages on other releases.
# configure honours EXTENSION_DIR as a cache variable, so exporting it
# overrides the default $prefix/lib/php/extensions/... layout.
# ---------------------------------------------------------------------------
# `|| true` keeps a missing/unreadable header inside the die() below
# instead of tripping `set -e` inside the command substitution.
ABI="$(sed -n 's/^#define ZEND_MODULE_API_NO[[:space:]]\+\([0-9]\{6,10\}\)$/\1/p' "$SRC_DIR/Zend/zend_modules.h" | head -n1 || true)"
[[ -n "$ABI" ]] || die "could not read ZEND_MODULE_API_NO from $SRC_DIR/Zend/zend_modules.h"
EXTENSION_DIR="/usr/lib/php/${ABI}${EXT_SUFFIX}"
export EXTENSION_DIR

# ---------------------------------------------------------------------------
# PHP 8.7 (git master): assemble the bootstrap toolchain before touching
# configure.  The deps land in $PREFIX/deps and are prepended to PATH for
# buildconf + make, which need them; a fresh focal container only provides
# autoconf 2.69 (master requires >= 2.71) and no PHP binary to run
# gen_stub.php.
# ---------------------------------------------------------------------------
DEPS_PREFIX="$PREFIX/deps"

build_dep() {
  # build_dep <name> <topdir> <url> [<url>...] — download (first working
  # URL), extract, configure/make/make install into $DEPS_PREFIX,
  # streaming the log only on failure.
  local name="$1" top="$2" log
  shift 2
  log="$WORK/${name}-build.log"
  echo "=== Building ${name} from source (host version insufficient) ==="
  if ! ( cd "$WORK" \
         && fetch_first "${name}.archive" "$@" \
         && tar -xf "${name}.archive" \
         && cd "$top" \
         && ./configure --prefix="$DEPS_PREFIX" \
         && make -j"$JOBS" \
         && make install ) >"$log" 2>&1; then
    cat "$log" >&2
    die "failed to build ${name}"
  fi
  echo "=== ${name} installed under $DEPS_PREFIX"
}

fetch_first() {
  # fetch_first <output-file> <url> [<url>...] — curl the first URL that
  # answers; GNU hosts like ftp.gnu.org are not reachable from every CI
  # network, so mirrors are tried in order.
  local out="$1"
  shift
  for url in "$@"; do
    curl -fsSL --retry 2 --connect-timeout 30 "$url" -o "$out" && return 0
    echo "download failed, trying next mirror: $url" >&2
  done
  return 1
}

ver_at_least() {
  # ver_at_least <installed-version> <required-version> — dotted numbers;
  # non-numeric tokens are ignored (e.g. "re2c 3.1" -> 3.1).
  python3 - "$1" "$2" <<'PY'
import sys

def key(v):
    return [int(p) for p in
            ("".join(ch for ch in t if ch.isdigit()) or "0" for t in v.split("."))
            ] if v else []

installed, required = key(sys.argv[1]), key(sys.argv[2])
while len(installed) < len(required):
    installed.append(0)
while len(required) < len(installed):
    required.append(0)
sys.exit(0 if installed >= required else 1)
PY
}

tool_version() {
  # tool_version <command> — first dotted-number sequence in --version.
  # Never fails: a missing tool must yield an EMPTY version (checked by
  # the callers), not kill the script — under `set -euo pipefail` a bare
  # pipeline would exit the whole run before the fallback logic runs.
  "$1" --version 2>/dev/null | head -n1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -n1 || true
}

if [[ "$PHP_VER" == "8.7" ]]; then
  mkdir -p "$DEPS_PREFIX"

  # bison >= 3.0 — no source fallback: it is in every Ubuntu archive
  # (focal ships 3.5.1); fail with an actionable message instead of
  # spending CI minutes compiling bison.
  BISON_VER="$(tool_version bison)"
  [[ -n "$BISON_VER" ]] || die "bison is required to build PHP 8.7 (apt-get install bison)"
  ver_at_least "$BISON_VER" 3.0 \
    || die "bison >= 3.0 is required to build PHP 8.7 (found ${BISON_VER})"

  # autoconf >= 2.71 (php-src master: AC_PREREQ([2.71]))
  AC_VER="$(tool_version autoconf)"
  if [[ -z "$AC_VER" ]] || ! ver_at_least "$AC_VER" 2.71; then
    build_dep autoconf "$WORK/autoconf-2.72" \
      "https://ftp.gnu.org/gnu/autoconf/autoconf-2.72.tar.gz" \
      "https://mirrors.kernel.org/gnu/autoconf/autoconf-2.72.tar.gz" \
      "https://mirror.csclub.uwaterloo.ca/gnu/autoconf/autoconf-2.72.tar.gz"
  fi

  # re2c >= 1.0.3 (regenerates the scanners a git checkout does not ship)
  RE2C_VER="$(tool_version re2c)"
  if [[ -z "$RE2C_VER" ]] || ! ver_at_least "$RE2C_VER" 1.0.3; then
    build_dep re2c "$WORK/re2c-3.1" \
      "https://github.com/skvadrik/re2c/releases/download/3.1/re2c-3.1.tar.xz"
  fi

  # A host PHP >= 8.1 runs gen_stub.php during configure/make.  When none
  # is on PATH, build a bootstrap PHP with this very script (guarded
  # against infinite recursion via BOOTSTRAP_PHP).
  HOST_VER="$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;' 2>/dev/null || true)"
  if [[ -z "$HOST_VER" ]] || ! ver_at_least "$HOST_VER" 8.1; then
    if [[ -n "${BOOTSTRAP_PHP:-}" ]]; then
      die "bootstrap PHP build requested inside a bootstrap PHP build"
    fi
    echo "=== No host PHP >= 8.1 found: building bootstrap PHP 8.6 first ==="
    BOOTSTRAP_PHP=1 bash "$SELF" 8.6 --prefix "$DEPS_PREFIX/bootstrap-php" --jobs "$JOBS"
  else
    echo "Using host PHP ${HOST_VER} for gen_stub.php"
  fi

  export PATH="$DEPS_PREFIX/bin:${PATH}"
  if [[ -x "$DEPS_PREFIX/bootstrap-php/bin/php" ]]; then
    export PATH="$DEPS_PREFIX/bootstrap-php/bin:${PATH}"
  fi

  echo "=== Running buildconf (regenerating ./configure for git master) ==="
  ( cd "$SRC_DIR" && ./buildconf --force )
fi

# ---------------------------------------------------------------------------
# Configure flags.  Everything is detected from ./configure --help so the
# same code path works across PHP 7.0 - 8.7:
#   - --without-pear   (skip the bundled PEAR installer; only offered by
#                      older branches — 8.1+ removed PEAR from the source)
#   - --enable-zts     (8.0+) vs --enable-maintainer-zts (7.x)
# For 8.7 this runs after buildconf, when ./configure exists.
# ---------------------------------------------------------------------------
HELP_OUT="$( cd "$SRC_DIR" && ./configure --help 2>/dev/null || true )"
[[ -n "$HELP_OUT" ]] || die "./configure --help produced no output in $SRC_DIR"

CONFIGURE_FLAGS=(
  --prefix="$PREFIX"
  --disable-all
  --enable-cli
  --enable-posix
  --enable-pcntl
)
if grep -q -- '--without-pear' <<<"$HELP_OUT"; then
  CONFIGURE_FLAGS+=(--without-pear)
fi
if [[ $ZTS -eq 1 ]]; then
  if grep -q -- '--enable-zts' <<<"$HELP_OUT"; then
    CONFIGURE_FLAGS+=(--enable-zts)
  else
    CONFIGURE_FLAGS+=(--enable-maintainer-zts)
  fi
fi

# ---------------------------------------------------------------------------
# Configure, make, install
# ---------------------------------------------------------------------------
echo "=== Configuring PHP ${PHP_VER} ($( [[ $ZTS -eq 1 ]] && echo 'ZTS' || echo 'NTS' )) ==="
echo "    prefix:        $PREFIX"
echo "    extension dir: $EXTENSION_DIR"
( cd "$SRC_DIR" && ./configure "${CONFIGURE_FLAGS[@]}" )

echo "=== Building (make -j${JOBS}) ==="
( cd "$SRC_DIR" && make -j"$JOBS" )

echo "=== Installing to $PREFIX ==="
( cd "$SRC_DIR" && make install )

# `make install` does NOT ship the ini templates — every distro PHP has
# one, and the guard test suite depends on the distro default of
# display_errors = Off: a PHP source build without any ini displays
# warnings on stdout, and e.g. the built-in-server based tests would
# see guard's "cannot open log file" warning (from the unwritable
# /var/log default) leaked into the HTTP response body.  php.ini-
# production carries that setting, so it becomes the active ini (the
# development template ships next to it, as distros do).
( cd "$SRC_DIR" && cp -f php.ini-production "$PREFIX/lib/php.ini" \
                    && cp -f php.ini-development "$PREFIX/lib/php.ini-development" \
                    && cp -f php.ini-production "$PREFIX/lib/php.ini-production" )

# make install only creates the extension dir when shared extensions are
# installed; with --disable-all there are none, so create it explicitly
# to keep `php -d extension_dir=...` and a manual guard.so install
# working.  Not fatal when running as an unprivileged user (CI runs as
# root; package.sh only stages paths anyway).
if ! mkdir -p -- "$EXTENSION_DIR" 2>/dev/null; then
  echo "Warning: could not create $EXTENSION_DIR (no permission?) — php-config still reports it" >&2
fi

# ---------------------------------------------------------------------------
# Sanity checks: the installed PHP must match the request and report the
# Debian-style extension dir — package.sh and check-deb.sh rely on both.
# ---------------------------------------------------------------------------
"$PREFIX/bin/php" -v | head -n1
INSTALLED_MM="$("$PREFIX/bin/php-config" --version | cut -d. -f1-2)"
[[ "$INSTALLED_MM" == "$PHP_VER" ]] || die "installed PHP is ${INSTALLED_MM}, expected ${PHP_VER}"

REPORTED_EXT_DIR="$("$PREFIX/bin/php-config" --extension-dir)"
[[ "$REPORTED_EXT_DIR" == "$EXTENSION_DIR" ]] \
  || die "php-config --extension-dir reports '$REPORTED_EXT_DIR', expected '$EXTENSION_DIR'"

if [[ $ZTS -eq 1 ]]; then
  "$PREFIX/bin/php" -r 'PHP_ZTS or exit(1);' || die "requested a ZTS build but PHP_ZTS is 0"
else
  "$PREFIX/bin/php" -r 'PHP_ZTS and exit(1);' || die "requested an NTS build but PHP_ZTS is 1"
fi

# Capture the module list first: piping `php -m` straight into grep under
# pipefail is a SIGPIPE race (grep -q exits on the first match and a fast
# writer then dies with 141).
MODULES="$("$PREFIX/bin/php" -m)" || die "php -m failed"
for mod in posix pcntl; do
  grep -qx "$mod" <<<"$MODULES" || die "the ${mod} extension is missing from the build"
done

echo "OK: PHP ${PHP_VER} $( [[ $ZTS -eq 1 ]] && echo 'ZTS' || echo 'NTS' ) installed at $PREFIX"
echo "OK: extension dir is $EXTENSION_DIR (Debian/sury layout — matches the php${PHP_VER}-guard package)"
echo "Add PHP to PATH:  export PATH=\"$PREFIX/bin:\$PATH\""
