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

cp guard.c guard_log.c guard_policy.c guard_rules.c \
   guard_internal.h guard_log.h guard_policy.h guard_rules.h \
   config.m4 "$BUILD_DIR/"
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
mkdir -p "$PKG_DIR/etc/logrotate.d"
mkdir -p "$PKG_DIR/etc/fail2ban/filter.d"
mkdir -p "$PKG_DIR/DEBIAN"

cp "${BUILD_DIR}/modules/${EXT_NAME}.so" "$PKG_DIR/usr/lib/php/${EXT_DIR_NAME}/${EXT_NAME}.so"
cp packaging/guard.ini "$PKG_DIR/etc/php/${PHP_VER}/mods-available/${EXT_NAME}.ini"
cp packaging/rules.conf "$PKG_DIR/etc/php-guard/${PHP_VER}/rules.conf"
cp packaging/whitelist.conf "$PKG_DIR/etc/php-guard/${PHP_VER}/whitelist.conf"

awk -v php_ver="$PHP_VER" '{
  gsub(/@PHP_VER@/, php_ver)
  print
}' packaging/logrotate.conf > "$PKG_DIR/etc/logrotate.d/php${PHP_VER}-guard"

# fail2ban filter for BLOCK events, one copy per PHP version (same
# per-version scheme as the logrotate snippet above: the package owns
# /etc/fail2ban/filter.d/php${PHP_VER}-guard.conf, so co-installed
# phpX.Y-guard packages never conflict).  fail2ban itself is not a
# dependency: the filter only becomes active when the operator enables
# a jail (see the jail example inside the file).
awk -v php_ver="$PHP_VER" '{
  gsub(/@PHP_VER@/, php_ver)
  print
}' packaging/fail2ban-filter.conf > "$PKG_DIR/etc/fail2ban/filter.d/php${PHP_VER}-guard.conf"

# ---------------------------------------------------------------------------
# Optional WeCom notifier — shipped as raw material only, NOT installed by
# default.  Plain `apt install php${PHP_VER}-guard` places nothing
# notifier-related into /etc and enables no service.  The material lives
# under /usr/share/php-guard/${PHP_VER}/ and the operator opts in by running
# install-notifier.sh, which copies the script + a sample config into
# /etc/php-guard/${PHP_VER}/ and the systemd unit (DISABLED) into
# /etc/systemd/system/, then prints the test/enable/start/stop commands.
# ---------------------------------------------------------------------------
NOTIFIER_SHARE="$PKG_DIR/usr/share/php-guard/${PHP_VER}"
mkdir -p "$NOTIFIER_SHARE"

# The notifier reports the php-guard version in every notice, in --check /
# --test output and in its startup line.  Substitute the GUARD_VERSION
# #define from guard.c — the extension's own version string — so notifier
# and extension always carry the same version.  A checkout copy without
# the substitution reports "(dev)".
GUARD_VERSION="$(sed -n 's/^#define GUARD_VERSION "\(.*\)"$/\1/p' guard.c | head -n 1)"
if [[ -z "$GUARD_VERSION" ]]; then
  GUARD_VERSION="$UPSTREAM"
fi

awk -v guard_version="$GUARD_VERSION" '{
  gsub(/@GUARD_VERSION@/, guard_version)
  print
}' guard-notifier.py > "$NOTIFIER_SHARE/guard-notifier.py"
chmod 0755 "$NOTIFIER_SHARE/guard-notifier.py"

if grep -q '@GUARD_VERSION@' "$NOTIFIER_SHARE/guard-notifier.py"; then
  echo "Error: @GUARD_VERSION@ placeholder left in packaged guard-notifier.py" >&2
  exit 1
fi

awk -v php_ver="$PHP_VER" '{
  gsub(/@PHP_VER@/, php_ver)
  print
}' notifier.env.example > "$NOTIFIER_SHARE/notifier.env.example"

awk -v php_ver="$PHP_VER" '{
  gsub(/@PHP_VER@/, php_ver)
  print
}' packaging/notifier.service.in > "$NOTIFIER_SHARE/php${PHP_VER}-guard-webhook-notifier.service"

awk -v php_ver="$PHP_VER" '{
  gsub(/@PHP_VER@/, php_ver)
  print
}' packaging/install-notifier.sh > "$NOTIFIER_SHARE/install-notifier.sh"
chmod 0755 "$NOTIFIER_SHARE/install-notifier.sh"

awk -v php_ver="$PHP_VER" -v deb_version="$DEB_VERSION" -v arch="$ARCH" '{
  gsub(/@PHP_VER@/, php_ver)
  gsub(/@DEB_VERSION@/, deb_version)
  gsub(/@ARCH@/, arch)
  print
}' packaging/control.in > "$PKG_DIR/DEBIAN/control"

cat > "$PKG_DIR/DEBIAN/postinst" <<EOF
#!/bin/sh
set -e
if [ "\$1" = "configure" ]; then
    SAPIS=\$(phpquery -S -v ${PHP_VER} 2>/dev/null || ls /etc/php/${PHP_VER}/ 2>/dev/null | grep -v mods-available)
    for sapi in \$SAPIS; do
        phpenmod -v ${PHP_VER} -s "\$sapi" ${EXT_NAME}
    done

    # ---- optional webhook notifier (WeCom/Slack/Discord/generic JSON) --
    # Not installed by default.  When the operator installed it earlier
    # (install-notifier.sh), keep the script and the unit in sync with this
    # package version; the operator's notifier.env is never touched.  A
    # fresh install only gets a hint pointing at the installer.
    #
    # 0.0.5-alpha renamed the unit (the notifier is multi-provider now, so
    # the unit no longer carries the WeCom name).  A system upgraded from
    # <= 0.0.4-alpha still has the legacy php${PHP_VER}-guard-notifier.service
    # installed and possibly enabled/running: migrate its activation state
    # to the new unit and remove the legacy file, so the two never fight
    # over the same script and notifier.env.
    if [ -f "/etc/php-guard/${PHP_VER}/guard-notifier.py" ] && [ -f "/usr/share/php-guard/${PHP_VER}/guard-notifier.py" ]; then
        install -m 0755 "/usr/share/php-guard/${PHP_VER}/guard-notifier.py" "/etc/php-guard/${PHP_VER}/guard-notifier.py"
        if [ -f "/usr/share/php-guard/${PHP_VER}/php${PHP_VER}-guard-webhook-notifier.service" ]; then
            OLD_UNIT="php${PHP_VER}-guard-notifier.service"
            NEW_UNIT="php${PHP_VER}-guard-webhook-notifier.service"
            LEGACY_ENABLED=0
            LEGACY_RUNNING=0
            if [ -d /run/systemd/system ]; then
                if systemctl is-enabled "\$OLD_UNIT" >/dev/null 2>&1; then LEGACY_ENABLED=1; fi
                if systemctl is-active --quiet "\$OLD_UNIT" >/dev/null 2>&1; then LEGACY_RUNNING=1; fi
            fi
            if [ -f "/etc/systemd/system/\$OLD_UNIT" ] || [ "\$LEGACY_ENABLED" = "1" ]; then
                if [ -d /run/systemd/system ]; then
                    systemctl disable --now "\$OLD_UNIT" >/dev/null 2>&1 || true
                fi
                rm -f "/etc/systemd/system/\$OLD_UNIT" "/etc/systemd/system/multi-user.target.wants/\$OLD_UNIT"
            fi
            install -m 0644 "/usr/share/php-guard/${PHP_VER}/\$NEW_UNIT" "/etc/systemd/system/\$NEW_UNIT"
            if [ -d /run/systemd/system ]; then
                systemctl daemon-reload >/dev/null 2>&1 || true
                if [ "\$LEGACY_ENABLED" = "1" ]; then
                    systemctl enable "\$NEW_UNIT" >/dev/null 2>&1 || true
                fi
                if [ "\$LEGACY_RUNNING" = "1" ]; then
                    systemctl restart "\$NEW_UNIT" >/dev/null 2>&1 || true
                else
                    # plain refresh of an already-installed notifier: pick up
                    # the refreshed script only if the service is running
                    systemctl try-restart "\$NEW_UNIT" >/dev/null 2>&1 || true
                fi
            fi
        fi
    else
        cat <<HINT
php-guard: the optional webhook notifier (WeCom / Slack / Discord / generic
JSON webhooks) is not installed.
To install it (notifier script + sample /etc/php-guard/${PHP_VER}/notifier.env
+ a DISABLED systemd service php${PHP_VER}-guard-webhook-notifier.service), run:

    sudo /usr/share/php-guard/${PHP_VER}/install-notifier.sh

It prints the test and enable/start/stop commands on success.
HINT
    fi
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

# ---------------------------------------------------------------------------
# Conffiles.  Everything this package ships under /etc is registered with
# dpkg, so an upgrade never silently overwrites an operator-edited config:
#
#   fresh install             -> file is installed
#   upgrade, file unmodified  -> replaced in place, no questions asked
#   upgrade, file modified    -> dpkg asks (interactive terminal):
#       Y or I  : install the package maintainer's version
#       N or O  : keep your currently-installed version  (default)
#       D       : show the differences between the versions
#       Z       : start a shell to examine the situation
#   upgrade without a terminal (unattended-upgrades, apt in scripts)
#                             -> the operator's file is kept and the packaged
#                                default is saved next to it as .dpkg-dist
#
# Upgrades from pre-conffile releases are covered as well: dpkg treats an
# existing file that becomes a conffile as operator data ("File on system
# created by you or by a script") and keeps it, saving the new default as
# <file>.dpkg-dist.
# ---------------------------------------------------------------------------
cat > "$PKG_DIR/DEBIAN/conffiles" <<EOF
/etc/php/${PHP_VER}/mods-available/${EXT_NAME}.ini
/etc/php-guard/${PHP_VER}/rules.conf
/etc/php-guard/${PHP_VER}/whitelist.conf
/etc/logrotate.d/php${PHP_VER}-guard
/etc/fail2ban/filter.d/php${PHP_VER}-guard.conf
EOF

# md5sums of the shipped data files (control area excluded).  dpkg records
# each conffile's shipped hash from these in its status database, so later
# upgrades can tell a pristine config from a locally edited one; it also
# makes `dpkg -V ${PKG_NAME}` usable.  Deterministic order for reproducible
# builds.
(
  cd "$PKG_DIR"
  find . -type f ! -path './DEBIAN/*' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 md5sum \
    | sed 's#  \./#  /#'
) > "$PKG_DIR/DEBIAN/md5sums"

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
  cp guard.c guard_log.c guard_policy.c guard_rules.c \
     guard_internal.h guard_log.h guard_policy.h guard_rules.h \
     config.m4 guard-notifier.py notifier.env.example "$SRC_STAGE/"
  # PECL / PIE manifests, so the source tree can also be installed with
  # `pecl install` / pickle / PIE.
  cp package.xml composer.json "$SRC_STAGE/"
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
  #
  # The `Files:` field MUST carry MD5 digests: apt tooling builds the
  # Sources index from it (dpkg-scansources rejects a sha256 there with
  # "invalid line in md5 checksums string" and silently drops the source
  # package).  The stronger sha256 travels alongside in the
  # `Checksums-Sha256:` field, which dpkg-scansources copies into the
  # Sources index as well — so both hashes are published for every
  # source package.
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
 $(md5sum "$SRC_TAR" | awk '{print $1}') $(stat -c%s "$SRC_TAR") ${SRC_BASE}.tar.gz
Checksums-Sha256:
 $(sha256sum "$SRC_TAR" | awk '{print $1}') $(stat -c%s "$SRC_TAR") ${SRC_BASE}.tar.gz
EOF

  echo "Built source package:"
  echo "  $SRC_TAR"
  echo "  $SRC_DSC"
fi
