#!/bin/sh
# install-notifier.sh — install or remove the optional php@PHP_VER@-guard
# webhook notifier (WeCom / Slack / Discord / generic JSON) on Ubuntu.
#
#   install (default)  copy the notifier script and a sample configuration
#                      into /etc/php-guard/@PHP_VER@/ and the systemd unit
#                      php@PHP_VER@-guard-webhook-notifier.service into
#                      /etc/systemd/system/.  The unit is installed
#                      DISABLED — nothing is enabled or started here; the
#                      commands printed on success show how to enable,
#                      start, stop and restart the service.
#   remove             stop/disable and delete the unit and the notifier
#                      script.  The configuration file notifier.env is KEPT
#                      (it holds your webhook keys).
#
# Migration: the unit was named php@PHP_VER@-guard-notifier.service up to
# php-guard 0.0.4-alpha (WeCom-only notifier).  When that legacy unit is
# found on install, its enabled/running state is carried over to the
# renamed unit and the legacy file is removed — the two never coexist.
#
# The PHP version is baked in at package build time, so co-installed
# phpX.Y-guard packages each manage their own /etc/php-guard/X.Y/ tree and
# their own unit name.
#
# Environment overrides (testing only):
#   PHPGUARD_NOTIFIER_ROOT  path prefix applied to the /usr/share and /etc
#                           destinations; also skips the root check and all
#                           systemctl calls, so tests can run unprivileged
set -eu

PHP_VER="@PHP_VER@"
ROOT="${PHPGUARD_NOTIFIER_ROOT:-}"

SHARE_DIR="${ROOT}/usr/share/php-guard/${PHP_VER}"
ETC_DIR="${ROOT}/etc/php-guard/${PHP_VER}"
UNIT_DST="${ROOT}/etc/systemd/system/php${PHP_VER}-guard-webhook-notifier.service"

SRC_PY="${SHARE_DIR}/guard-notifier.py"
SRC_ENV="${SHARE_DIR}/notifier.env.example"
SRC_UNIT="${SHARE_DIR}/php${PHP_VER}-guard-webhook-notifier.service"

DST_PY="${ETC_DIR}/guard-notifier.py"
DST_ENV="${ETC_DIR}/notifier.env"
UNIT="php${PHP_VER}-guard-webhook-notifier.service"

# Pre-0.0.5-alpha unit (WeCom-only notifier) left on the system by an
# upgrade; migrated by do_install, cleaned up by do_remove.
LEGACY_UNIT="php${PHP_VER}-guard-notifier.service"
LEGACY_UNIT_DST="${ROOT}/etc/systemd/system/${LEGACY_UNIT}"
WANTS_DIR="${ROOT}/etc/systemd/system/multi-user.target.wants"
LEGACY_ENABLED=0
LEGACY_RUNNING=0

need_root() {
    # The root check does not apply to prefixed test runs
    # (PHPGUARD_NOTIFIER_ROOT set).
    if [ -n "$ROOT" ]; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ]; then
        echo "install-notifier: must run as root — try: sudo $0 $*" >&2
        exit 1
    fi
}

daemon_reload() {
    # Best effort: skipped in chroots/containers without a running systemd
    # and in test runs (PHPGUARD_NOTIFIER_ROOT set).
    if [ -z "$ROOT" ] && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
}

systemd_live() {
    [ -z "$ROOT" ] && [ -d /run/systemd/system ]
}

migrate_legacy_unit() {
    # Detect the legacy unit (<= 0.0.4-alpha), note its activation state,
    # then stop/disable and remove it.  do_install restores the state on
    # the renamed unit after installing it.  Safe to run repeatedly.
    if [ -e "$WANTS_DIR/$LEGACY_UNIT" ]; then
        LEGACY_ENABLED=1
    fi
    if systemd_live && systemctl is-active --quiet "$LEGACY_UNIT" >/dev/null 2>&1; then
        LEGACY_RUNNING=1
    fi
    if [ -f "$LEGACY_UNIT_DST" ] || [ "$LEGACY_ENABLED" -eq 1 ]; then
        if systemd_live; then
            systemctl disable --now "$LEGACY_UNIT" >/dev/null 2>&1 || true
        fi
        rm -f "$LEGACY_UNIT_DST" "$WANTS_DIR/$LEGACY_UNIT"
        daemon_reload
        echo "migrated legacy unit: $LEGACY_UNIT_DST -> $UNIT_DST"
    fi
}

do_install() {
    need_root
    for f in "$SRC_PY" "$SRC_ENV" "$SRC_UNIT"; do
        if [ ! -f "$f" ]; then
            echo "install-notifier: package file missing: $f" >&2
            echo "  (reinstall the php${PHP_VER}-guard package)" >&2
            exit 1
        fi
    done

    migrate_legacy_unit

    mkdir -p "$ETC_DIR"
    install -m 0755 "$SRC_PY" "$DST_PY"

    # The sample config becomes the live config on first install and is
    # NEVER overwritten afterwards — it carries the operator's webhook keys.
    if [ -f "$DST_ENV" ]; then
        echo "kept existing config: $DST_ENV (not overwritten)"
    else
        install -m 0600 "$SRC_ENV" "$DST_ENV"
        echo "installed sample config: $DST_ENV (contains placeholder URLs — edit it)"
    fi

    mkdir -p "$(dirname "$UNIT_DST")"
    install -m 0644 "$SRC_UNIT" "$UNIT_DST"
    daemon_reload

    # Restore the activation state carried over from a migrated legacy
    # unit (enabled and/or running before the rename).
    if [ "$LEGACY_ENABLED" -eq 1 ]; then
        if systemd_live; then
            systemctl enable "$UNIT" >/dev/null 2>&1 || true
        else
            mkdir -p "$WANTS_DIR"
            ln -sfn "$UNIT_DST" "$WANTS_DIR/$UNIT"
        fi
    fi
    if [ "$LEGACY_RUNNING" -eq 1 ] && systemd_live; then
        systemctl restart "$UNIT" >/dev/null 2>&1 || true
    fi

    if [ "$LEGACY_ENABLED" -eq 1 ]; then
        UNIT_STATE="enabled — migrated from the legacy unit"
    else
        UNIT_STATE="installed DISABLED"
    fi

    cat <<EOF

php-guard webhook notifier for PHP ${PHP_VER} installed successfully:

  notifier script : ${DST_PY}
  configuration   : ${DST_ENV}   (sample — edit before enabling)
  systemd unit    : ${UNIT_DST}   (${UNIT_STATE})

Next steps
  1. Put your webhook URL(s) into the configuration (WeCom, Slack,
     Discord and/or generic JSON; at least one BLOCK URL of any provider):
       sudo ${EDITOR:-nano} ${DST_ENV}
  2. Send a test message to every configured webhook to verify the URL(s):
       sudo python3 ${DST_PY} --test
     (offline configuration check, nothing is sent:
       sudo python3 ${DST_PY} --check)
  3. Enable and start the service (it stays disabled until you do this):
       sudo systemctl enable --now ${UNIT}

Manage the service
  sudo systemctl start    ${UNIT}
  sudo systemctl stop     ${UNIT}
  sudo systemctl restart  ${UNIT}
  sudo systemctl status   ${UNIT}
  sudo systemctl disable  ${UNIT}

The service does NOT restart-loop while the configuration is missing or
still contains the sample placeholder: the notifier exits with code 2 and
the unit sets RestartPreventExitStatus=2.  Check the journal with:
  journalctl -u ${UNIT}
EOF

    if [ "$LEGACY_ENABLED" -eq 1 ] || [ "$LEGACY_RUNNING" -eq 1 ]; then
        echo
        echo "Migration note: the legacy unit ${LEGACY_UNIT} (pre-0.0.5 name)"
        echo "was found enabled=${LEGACY_ENABLED} running=${LEGACY_RUNNING}; the renamed"
        echo "service ${UNIT} has taken its place with the same activation state."
    fi
}

do_remove() {
    need_root
    if systemd_live; then
        systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
        systemctl disable --now "$LEGACY_UNIT" >/dev/null 2>&1 || true
    fi
    if [ -f "$UNIT_DST" ]; then
        rm -f "$UNIT_DST"
        echo "removed unit: $UNIT_DST"
    fi
    # Legacy unit (<= 0.0.4-alpha name): remove it too, so `remove` also
    # cleans up systems that were upgraded but not re-installed.
    rm -f "$WANTS_DIR/$LEGACY_UNIT"
    if [ -f "$LEGACY_UNIT_DST" ]; then
        rm -f "$LEGACY_UNIT_DST"
        echo "removed legacy unit: $LEGACY_UNIT_DST"
    fi
    daemon_reload
    if [ -f "$DST_PY" ]; then
        rm -f "$DST_PY"
        echo "removed notifier script: $DST_PY"
    fi
    if [ -f "$DST_ENV" ]; then
        echo "kept configuration (contains your webhook keys): $DST_ENV"
        echo "  delete it manually if you no longer need it"
    fi
    echo "php-guard webhook notifier for PHP ${PHP_VER} removed."
}

usage() {
    cat <<EOF
Usage: install-notifier.sh [install|remove|help]

  install (default)  install the notifier into /etc/php-guard/${PHP_VER}/
                     and the DISABLED systemd unit into /etc/systemd/system/
                     (migrates the pre-0.0.5 php${PHP_VER}-guard-notifier.service
                     if present, keeping its enabled/running state)
  remove             stop/disable and remove the unit and the notifier
                     script (keeps ${DST_ENV})
  help               show this help

Environment overrides (testing only):
  PHPGUARD_NOTIFIER_ROOT   path prefix for the /usr/share and /etc destinations
EOF
}

case "${1:-install}" in
    install)        do_install ;;
    remove)         do_remove ;;
    help|-h|--help) usage ;;
    *)
        echo "install-notifier: unknown command: $1" >&2
        usage >&2
        exit 2
        ;;
esac
