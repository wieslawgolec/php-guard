#!/usr/bin/env bash
# tools/package.sh — build Ubuntu .deb (and optional matching source package)
# for one PHP version.
#
# Naming follows the existing convention in this script:
#   Binary : pkg/php${PHP_VER}-guard_${UPSTREAM}-${DEB_REV}+ubuntu${UBUNTU_RELEASE}_${ARCH}.deb
#   Source : pkg/php${PHP_VER}-guard_${UPSTREAM}-${DEB_REV}+ubuntu${UBUNTU_RELEASE}.tar.gz
#   DSC    : pkg/php${PHP_VER}-guard_${UPSTREAM}-${DEB_REV}+ubuntu${UBUNTU_RELEASE}.dsc
#
# Usage:
#   ./tools/package.sh <php-version>          # binary only (default)
#   ./tools/package.sh --source <php-version> # binary + source package
#
# Environment:
#   VERSION           upstream version (default: from git describe / tag)
#   DEB_REV           packaging revision (default: 1)
#   UBUNTU_RELEASE    e.g. 24.04 (default: detected from host)
#   SOURCE_DATE_EPOCH for reproducible builds (default: commit timestamp)
#
set -euo pipefail

SOURCE_MODE=0
if [[ "${1:-}" == "--source" ]]; then
  SOURCE_MODE=1
  shift
fi

if [[ $# -ne 1 ]] || [[ ! $1 =~ ^[0-9]+\.[0-9]+$ ]]; then
  printf 'Error: expected exactly one PHP version argument in X.Y format\n' >&2
  exit 1
fi
PHP_VER="$1"
EXT_NAME="guard"

# Always run from checkout root
SCRIPT_PATH="$(readlink -f -- "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P)"
REPO_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd -P)"
cd -- "$REPO_ROOT"

# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------
if [ -z "${VERSION:-}" ]; then
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0)"
fi
UPSTREAM="${VERSION#v}"
UPSTREAM="${UPSTREAM%%-*}"
if ! [[ "$UPSTREAM" =~ ^[0-9] ]]; then
  UPSTREAM="0.0.0"
fi

DEB_REV="${DEB_REV:-1}"

if [ -z "${UBUNTU_RELEASE:-}" ]; then
  if command -v lsb_release >/dev/null 2>&1; then
    UBUNTU_RELEASE="$(lsb_release -rs)"
  elif [ -r /etc/os-release ]; then
    . /etc/os-release
    UBUNTU_RELEASE="${VERSION_ID:-unknown}"
  else
    UBUNTU_RELEASE="unknown"
  fi
fi

DEB_VERSION="${UPSTREAM}-${DEB_REV}+ubuntu${UBUNTU_RELEASE}"
ARCH="$(dpkg --print-architecture)"
PKG_NAME="php${PHP_VER}-${EXT_NAME}"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"

# ---------------------------------------------------------------------------
# Build the extension
# ---------------------------------------------------------------------------
PHP_CONFIG="$(type -P php-config || true)"
[[ -n "$PHP_CONFIG" && "$PHP_CONFIG" == /* ]] || PHP_CONFIG="$PWD/$PHP_CONFIG"
PHPIZE="$(type -P phpize || true)"
[[ -n "$PHPIZE" && "$PHPIZE" == /* ]] || PHPIZE="$PWD/$PHPIZE"

if [[ ! -f "$PHP_CONFIG" || ! -x "$PHP_CONFIG" || ! -f "$PHPIZE" || ! -x "$PHPIZE" ]]; then
  echo "php-config / phpize not found for PHP ${PHP_VER}. Install php${PHP_VER}-dev." >&2
  exit 1
fi

if ! php_config_ver="$("$PHP_CONFIG" --version)"; then
  printf 'Error: php-config --version failed\n' >&2
  exit 1
fi

if [[ ! $php_config_ver =~ ^([0-9]+\.[0-9]+)\.[0-9]+([A-Za-z.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
  printf 'Error: unparseable php-config --version output: %s\n' "$php_config_ver" >&2
  exit 1
fi

if [[ ${BASH_REMATCH[1]} != "$PHP_VER" ]]; then
  printf 'Error: php-config --version (%s) does not match requested PHP %s\n' "$php_config_ver" "$PHP_VER" >&2
  exit 1
fi

EXT_DIR="$("$PHP_CONFIG" --extension-dir)"
EXT_DIR_NAME="$(basename "$EXT_DIR")"

mkdir -p build pkg
BUILD_DIR="$(mktemp -d "build/${EXT_NAME}.XXXXXX")"
trap 'rm -rf -- "$BUILD_DIR"' EXIT

cp guard.c config.m4 "$BUILD_DIR/"
(
  cd "$BUILD_DIR"
  "$PHPIZE"
  ./configure --with-php-config="$PHP_CONFIG" --enable-guard
  make -j"$(nproc)"
)

# ---------------------------------------------------------------------------
# Binary package tree (unchanged from original package.sh)
# ---------------------------------------------------------------------------
PKG_DIR="pkg/${PKG_NAME}_${DEB_VERSION}_${ARCH}"
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR/usr/lib/php/${EXT_DIR_NAME}"
mkdir -p "$PKG_DIR/etc/php/${PHP_VER}/mods-available"
mkdir -p "$PKG_DIR/etc/php-guard/${PHP_VER}/policy.d"
mkdir -p "$PKG_DIR/DEBIAN"

cp "${BUILD_DIR}/modules/${EXT_NAME}.so" "$PKG_DIR/usr/lib/php/${EXT_DIR_NAME}/${EXT_NAME}.so"
cp packaging/guard.ini "$PKG_DIR/etc/php/${PHP_VER}/mods-available/${EXT_NAME}.ini"
cp packaging/rules.conf "$PKG_DIR/etc/php-guard/${PHP_VER}/rules.conf"

cat > "$PKG_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${DEB_VERSION}
Architecture: ${ARCH}
Maintainer: Wieslaw Golec <wieslawgolec@crazysales.com.au>
Section: php
Priority: optional
Homepage: https://github.com/wieslawgolec/php-guard
Depends: php${PHP_VER}-common
Provides: php-guard
Multi-Arch: same
Description: PHP security guard extension for PHP ${PHP_VER}
 php-guard hooks dangerous functions (exec, system, shell_exec, passthru,
 proc_open, popen, pcntl_exec, putenv, dl, assert) and eval(), logs every
 call, and can optionally block them according to configurable POSIX
 Extended Regular Expression rules.
EOF

cat > "$PKG_DIR/DEBIAN/postinst" <<EOF
#!/bin/sh
set -e
if [ "\$1" = "configure" ]; then
    SAPIS=\$(phpquery -S -v ${PHP_VER} 2>/dev/null || ls /etc/php/${PHP_VER}/ 2>/dev/null | grep -v mods-available)
    for sapi in \$SAPIS; do
        phpenmod -v ${PHP_VER} -s "\$sapi" ${EXT_NAME}
    done
fi
EOF

cat > "$PKG_DIR/DEBIAN/prerm" <<EOF
#!/bin/sh
set -e
if [ "\$1" = "remove" ] || [ "\$1" = "upgrade" ]; then
    SAPIS=\$(phpquery -S -v ${PHP_VER} 2>/dev/null || ls /etc/php/${PHP_VER}/ 2>/dev/null | grep -v mods-available)
    for sapi in \$SAPIS; do
        phpdismod -v ${PHP_VER} -s "\$sapi" ${EXT_NAME}
    done
fi
EOF

chmod 0755 "$PKG_DIR/DEBIAN/postinst" "$PKG_DIR/DEBIAN/prerm"

DEB_FILE="pkg/${PKG_NAME}_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG_DIR" "$DEB_FILE"
echo "Built binary: $DEB_FILE"

# ---------------------------------------------------------------------------
# Optional source package (Ubuntu naming, native format — no debian.tar.xz)
# ---------------------------------------------------------------------------
if [[ "$SOURCE_MODE" -eq 1 ]]; then
  SRC_BASE="${PKG_NAME}_${DEB_VERSION}"
  SRC_TAR="pkg/${SRC_BASE}.tar.gz"
  SRC_DSC="pkg/${SRC_BASE}.dsc"

  # Staging directory that will become the root of the source tarball
  SRC_STAGE="$(mktemp -d "pkg/src-stage.XXXXXX")"
  trap 'rm -rf -- "$BUILD_DIR" "$SRC_STAGE"' EXIT

  # Include the files needed to rebuild this package
  mkdir -p "$SRC_STAGE"
  cp guard.c config.m4 "$SRC_STAGE/"
  cp -r packaging "$SRC_STAGE/"
  # Keep the packaging script itself so the source is self-contained
  mkdir -p "$SRC_STAGE/tools"
  cp tools/package.sh "$SRC_STAGE/tools/"
  # Optional but useful
  [[ -f LICENSE ]] && cp LICENSE "$SRC_STAGE/"
  [[ -f README.md ]] && cp README.md "$SRC_STAGE/"
  [[ -f build.sh ]] && cp build.sh "$SRC_STAGE/"

  # Single source tarball named exactly like the binary package (without arch)
  tar -C "$SRC_STAGE" -czf "$SRC_TAR" .

  # .dsc using Format: 3.0 (native) — one tarball, no debian.tar.xz
  cat > "$SRC_DSC" <<EOF
Format: 3.0 (native)
Source: ${PKG_NAME}
Binary: ${PKG_NAME}
Architecture: any
Version: ${DEB_VERSION}
Maintainer: Wieslaw Golec <wieslawgolec@crazysales.com.au>
Homepage: https://github.com/wieslawgolec/php-guard
Standards-Version: 4.6.2
Build-Depends: php${PHP_VER}-dev, build-essential
Files:
 $(sha256sum "$SRC_TAR" | awk '{print $1}') $(stat -c%s "$SRC_TAR") ${SRC_BASE}.tar.gz
EOF

  echo "Built source package:"
  echo "  $SRC_TAR"
  echo "  $SRC_DSC"
fi
