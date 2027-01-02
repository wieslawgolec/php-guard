#!/usr/bin/env bash
# tests/functional-suite.sh — run the full php-guard functional test suite
# against a built guard.so.
#
# Usage: tests/functional-suite.sh <path/to/guard.so>
#
# The `php` binary is taken from PATH; every test run in the extension's
# CI matrix (hosted runner or Ubuntu 20.04 container) funnels through
# this script so the two environments execute exactly the same suite.
#
# Environment notes:
#   - every test writes its guard log under /tmp (no /var/log needed)
#   - the chown in the rules-ownership test needs root or sudo — the
#     script uses sudo only when not running as root (CI containers run
#     as root, hosted runners as the unprivileged `runner` user)
#   - a gdb backtrace is printed when a test crashes (exit code >= 128)
#     — gdb on the PATH is optional; without it the crash is still
#     reported through the failing exit code
#   - exit code 0 only when every single test passed; the last line
#     summarises the per-test codes
set -uo pipefail

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$REPO_DIR"

fail_usage() { printf 'Usage: %s <path/to/guard.so>\n' "$0" >&2; exit 2; }

[[ $# -eq 1 ]] || fail_usage
GUARD_SO="$1"
[[ -f "$GUARD_SO" ]] || { printf 'guard.so not found: %s\n' "$GUARD_SO" >&2; exit 2; }
command -v php >/dev/null 2>&1 || { printf 'php not found on PATH\n' >&2; exit 2; }

# Only use sudo when actually unprivileged (container rows run as root).
SUDO=""
[ "$(id -u)" = "0" ] || SUDO="sudo"

# gdb backtrace on crash — printed for every non-zero exit of the smoke
# commands and for signal-death (>= 128) of the functional tests.
run_smoke_with_gdb() {
  local label="$1"; shift
  echo "::group::Smoke test: $label"
  "$@" 2>&1 | tee /tmp/php-guard-smoke.log
  local code=${PIPESTATUS[0]}
  echo "--- exit code: $code ---"
  echo "::endgroup::"

  if [ "$code" -ne 0 ]; then
    echo "::group::gdb backtrace: $label (exit=$code)"
    USE_ZEND_ALLOC=0 ZEND_DONT_UNLOAD_MODULES=1 \
      gdb --batch \
        -ex "set pagination off" \
        -ex "set print frame-arguments all" \
        -ex "run" -ex "bt full" -ex "info registers" \
        -ex "x/16i \$pc" -ex "quit" \
        --args "$@" 2>&1 || true
    echo "::endgroup::"
  fi
  return "$code"
}

run_with_gdb() {
  local label="$1"; shift
  echo "::group::$label"
  "$@" 2>&1 | tee /tmp/php-guard-smoke.log
  local code=${PIPESTATUS[0]}
  echo "--- exit code: $code ---"
  echo "::endgroup::"
  if [ "$code" -ne 0 ] && [ "$code" -ge 128 ]; then
    echo "::group::gdb backtrace: $label (exit=$code)"
    USE_ZEND_ALLOC=0 ZEND_DONT_UNLOAD_MODULES=1 \
      gdb --batch \
        -ex "set pagination off" \
        -ex "set print frame-arguments all" \
        -ex "run" -ex "bt full" -ex "info registers" \
        -ex "x/16i \$pc" -ex "quit" \
        --args "$@" 2>&1 || true
    echo "::endgroup::"
  fi
  return "$code"
}

# ---------------------------------------------------------------------------
# Syntax check of the test scripts themselves (all bundled PHP versions)
# ---------------------------------------------------------------------------
echo "=== Syntax check of tests/*.php ==="
found=0
for f in tests/test_*.php; do
  [ -f "$f" ] || continue
  found=1
  php -l "$f" || exit 1
done
[ "$found" -eq 1 ] || { echo "No test files found matching tests/test_*.php" >&2; exit 1; }

EXT="-d extension=$GUARD_SO"
UID_=$(id -u)
GID_=$(id -g)
OWN="-d guard.policy_owner=$UID_ -d guard.policy_group=$GID_"
OWN_SKIP="-d guard.policy_owner=* -d guard.policy_group=*"

# Fresh state.  The tests write fixed /tmp paths and several of them count
# lines or expect "nothing on disk yet" — a log left behind by an earlier
# run on the same machine would be appended to and turn those checks
# into false failures (LOGHIT, ROT, RID).  CI runners start empty; a local
# rerun does not.
rm -f /tmp/php-guard-*.log /tmp/php-guard-*.log.rotated /tmp/php-guard-rules-*.txt \
      /tmp/php-guard-whitelist-*.txt /tmp/php-guard-owner-rules.txt

# ---------------------------------------------------------------------------
# Smoke test: extension loads and registers its functions
# ---------------------------------------------------------------------------
run_smoke_with_gdb "php -m" \
  php $EXT -m
RC_M=$?

run_smoke_with_gdb "php -r function_exists" \
  php $EXT -r 'var_dump(function_exists("guard_reload"));'
RC_R=$?

RC_SMOKE=0
[ "$RC_M" -eq 0 ] && [ "$RC_R" -eq 0 ] || RC_SMOKE=1

# ---------------------------------------------------------------------------
# Functional tests, split per mode (a failure in one must not hide the
# results of the others — every test runs, every code is reported)
# ---------------------------------------------------------------------------

# ---- LOG mode ----
run_with_gdb "LOG mode" \
  php $EXT -d guard.mode=log \
      -d guard.log_file=/tmp/php-guard-log.log \
      tests/test_log_mode.php
RC_LOG=$?

# ---- LOG mode hit classification (whitelist / rule / none) ----
: > /tmp/php-guard-rules-loghit.txt
: > /tmp/php-guard-whitelist-loghit.txt

run_with_gdb "LOG mode hit classification" \
  php $EXT -d guard.mode=log \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-loghit.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-loghit.txt \
      -d guard.log_file=/tmp/php-guard-loghit.log \
      tests/test_log_hit_classification.php
RC_LOGHIT=$?

# ---- BLOCK_ALL ----
run_with_gdb "BLOCK_ALL mode" \
  php $EXT -d guard.mode=block_all \
      -d guard.log_file=/tmp/php-guard-block-all.log \
      tests/test_block_all.php
RC_BA=$?

# ---- BLOCK_PATTERN (rules + whitelist written by the test) ----
: > /tmp/php-guard-rules-pattern.txt
: > /tmp/php-guard-whitelist-pattern.txt

run_with_gdb "BLOCK_PATTERN mode" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-pattern.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-pattern.txt \
      -d guard.log_file=/tmp/php-guard-block-pattern.log \
      tests/test_block_pattern.php
RC_BP=$?

# ---- empty_rules_action default (block) ----
: > /tmp/php-guard-rules-empty.txt

run_with_gdb "empty_rules_action default = block" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-empty.txt \
      -d guard.log_file=/tmp/php-guard-empty.log \
      tests/test_empty_rules_block.php
RC_EMPTY=$?

# ---- Policy directory (drop-in, owner/group checks) ----
run_with_gdb "Policy directory" \
  env GUARD_TEST_CHILD_GDB=1 \
  php $EXT -d guard.mode=log \
      -d guard.log_file=/tmp/php-guard-policy.log \
      -d guard.rules_file= \
      tests/test_policy.php
RC_POL=$?

# ---- Reload behaviour ----
: > /tmp/php-guard-rules-reload.txt

run_with_gdb "Reload behaviour" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.rules_file=/tmp/php-guard-rules-reload.txt \
      -d guard.log_file=/tmp/php-guard-reload.log \
      -d guard.allow_runtime_reload=1 \
      -d guard.empty_rules_action=allow \
      tests/test_reload.php
RC_RL=$?

# ---- guard.reload_interval: throttled mtime check (php -S, ~8 s) ----
# The parent runs in mode=log (it only locates guard.so and checks the
# default); every scenario drives a built-in-server child in
# block_pattern so several requests share one process: with an interval
# the change is seen only after it elapses, with the default it is seen
# by the next request, and guard_reload() is never delayed.
run_with_gdb "Reload interval" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d 'guard.policy_dir=' \
      -d guard.log_file=/tmp/php-guard-reload-interval.log \
      tests/test_reload_interval.php
RC_RLI=$?

# ---- NONE mode ----
run_with_gdb "NONE mode" \
  php $EXT -d guard.mode=none \
      -d guard.log_file=/tmp/php-guard-none.log \
      tests/test_none_mode.php
RC_NONE=$?

# ---- DISABLED mode ----
run_with_gdb "DISABLED mode" \
  php $EXT -d guard.mode=disabled \
      -d guard.log_file=/tmp/php-guard-disabled.log \
      tests/test_disabled_mode.php
RC_DIS=$?

# ---- Symlink rules file refused ----
: > /tmp/php-guard-rules-symlink.txt

run_with_gdb "Rules symlink refused" \
  php $EXT -d guard.mode=block_pattern \
      $OWN_SKIP \
      -d guard.allow_runtime_reload=1 \
      -d guard.empty_rules_action=block \
      -d guard.rules_file=/tmp/php-guard-rules-symlink.txt \
      -d guard.log_file=/tmp/php-guard-symlink.log \
      tests/test_rules_symlink.php
RC_SYM=$?

# ---- Log escaping ($_SERVER values) ----
: > /tmp/php-guard-rules-logesc.txt

run_with_gdb "Log escaping" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-logesc.txt \
      -d guard.log_file=/tmp/php-guard-logesc.log \
      tests/test_log_escape.php
RC_ESC=$?

# ---- Hardened default rules (shipped packaging/rules.conf) ----
run_with_gdb "Default rules hardening" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d "guard.rules_file=$PWD/packaging/rules.conf" \
      -d guard.log_file=/tmp/php-guard-defrules.log \
      tests/test_default_rules.php
RC_DEF=$?

# ---- Rules ownership ----
OWNER_FILE=/tmp/php-guard-owner-rules.txt
printf 'exec\t.*\n' > "$OWNER_FILE"
chmod 0644 "$OWNER_FILE"

# Matching owner: file owned by the current user, guard expects that uid.
# exec("echo x") matches ".*" → exception says 'blocked by rule .*'.
run_with_gdb "Rules ownership (matching owner)" \
  env GUARD_OWNER_TEST_EXPECT=allowed \
  php $EXT -d guard.mode=block_pattern \
      -d guard.policy_owner=$UID_ -d guard.policy_group=$GID_ \
      -d guard.rules_file="$OWNER_FILE" \
      -d guard.log_file=/tmp/php-guard-owner-match.log \
      tests/test_rules_ownership.php
RC_OWNM=$?

# Wrong owner: chown the file to nobody (uid 65534), guard still expects
# the current uid.  Rules refused → 0 rules → (no_rules) fallback → same
# exception path, different rule name.
$SUDO chown 65534:65534 "$OWNER_FILE"
run_with_gdb "Rules ownership (wrong owner)" \
  env GUARD_OWNER_TEST_EXPECT=blocked \
  php $EXT -d guard.mode=block_pattern \
      -d guard.policy_owner=$UID_ -d guard.policy_group=$GID_ \
      -d guard.rules_file="$OWNER_FILE" \
      -d guard.log_file=/tmp/php-guard-owner-wrong.log \
      tests/test_rules_ownership.php
RC_OWNW=$?

# ---- Allowlist invariant (block_all + whitelist) ----
: > /tmp/php-guard-rules-allowlist-wl.txt

run_with_gdb "Allowlist invariant" \
  php $EXT -d guard.mode=block_all \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file= \
      -d guard.whitelist_file=/tmp/php-guard-rules-allowlist-wl.txt \
      -d guard.log_file=/tmp/php-guard-allowlist.log \
      tests/test_allowlist_invariant.php
RC_ALLOW=$?

# ---- block_pattern known-bypass documentation ----
: > /tmp/php-guard-rules-bypass.txt

run_with_gdb "block_pattern bypass documentation" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-bypass.txt \
      -d guard.log_file=/tmp/php-guard-bypass.log \
      tests/test_block_pattern_bypass.php
RC_BYPASS=$?

# ---- guard_list field matching (in-process + php -S headers) ----
: > /tmp/php-guard-rules-fields.txt
: > /tmp/php-guard-whitelist-fields.txt

run_with_gdb "guard_list field matching" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.empty_rules_action=block \
      -d guard.rules_file=/tmp/php-guard-rules-fields.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-fields.txt \
      -d guard.log_file=/tmp/php-guard-fields.log \
      tests/test_guard_list_fields.php
RC_FIELDS=$?

# ---- dir-policy mode reset (two sequential requests, php -S) ----
run_with_gdb "Dir policy mode reset" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d guard.log_file=/tmp/php-guard-mode-reset.log \
      tests/test_policy_mode_reset.php
RC_MRESET=$?

# ---- proc_open()/pcntl_exec() env-map keys visible to rules ----
: > /tmp/php-guard-rules-env.txt
: > /tmp/php-guard-whitelist-env.txt

run_with_gdb "proc_open env maps" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-env.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-env.txt \
      -d guard.log_file=/tmp/php-guard-env.log \
      tests/test_proc_open_env.php
RC_PENV=$?

# ---- mail() / mb_send_mail() hooks (mb part SKIPs w/o mbstring) ----
: > /tmp/php-guard-rules-mail.txt
: > /tmp/php-guard-whitelist-mail.txt

# sendmail_path=/bin/true: the allowed mail() calls really
# execute, and the default /usr/sbin/sendmail is absent on
# runners — /bin/true keeps them silent.
run_with_gdb "mail hooks" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-mail.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-mail.txt \
      -d guard.log_file=/tmp/php-guard-mail.log \
      -d sendmail_path=/bin/true \
      tests/test_mail_hooks.php
RC_MAIL=$?

# ---- imap_open() hook (SKIPs without the imap extension) ----
# Add `imap` to the setup-php `extensions:` list (hosted rows) to make
# this step exercise the real hook; without imap — e.g. the focal
# source-built PHP, which is `--disable-all` — it SKIPs.
: > /tmp/php-guard-rules-imap.txt
: > /tmp/php-guard-whitelist-imap.txt

run_with_gdb "imap_open hook" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-imap.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-imap.txt \
      -d guard.log_file=/tmp/php-guard-imap.log \
      tests/test_imap_open.php
RC_IMAP=$?

# ---- log-only include/require + error_log visibility hooks ----
: > /tmp/php-guard-rules-inc.txt
: > /tmp/php-guard-whitelist-inc.txt

run_with_gdb "include/error_log visibility hooks" \
  php $EXT -d guard.mode=log \
      $OWN \
      -d guard.include_hook=1 \
      -d guard.error_log_hook=1 \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-inc.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-inc.txt \
      -d guard.log_file=/tmp/php-guard-inc.log \
      tests/test_include_hook.php
RC_INC=$?

# ---- per-rule action=log (staged rollout) ----
: > /tmp/php-guard-rules-al.txt
: > /tmp/php-guard-whitelist-al.txt

run_with_gdb "per-rule action=log" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-al.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-al.txt \
      -d guard.log_file=/tmp/php-guard-al.log \
      tests/test_rule_action_log.php
RC_ALOG=$?

# ---- backtrace on LOG lines + ISO-8601 UTC timestamps ----
run_with_gdb "backtrace_log" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d guard.backtrace_log=1 \
      -d guard.log_file=/tmp/php-guard-btlog.log \
      tests/test_backtrace_log.php
RC_BTLOG=$?

# ---- request-variable capture on BLOCK lines ----
: > /tmp/php-guard-rules-rv.txt
: > /tmp/php-guard-whitelist-rv.txt

run_with_gdb "request vars capture" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.log_request_vars=1 \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-rv.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-rv.txt \
      -d guard.log_file=/tmp/php-guard-rv.log \
      tests/test_request_vars.php
RC_RVARS=$?

# ---- putenv() value redaction (default on + disabled run) ----
: > /tmp/php-guard-rules-ptv.txt
: > /tmp/php-guard-whitelist-ptv.txt

run_with_gdb "putenv redaction (default)" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.redact_putenv=1 \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-ptv.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-ptv.txt \
      -d guard.log_file=/tmp/php-guard-ptv.log \
      tests/test_putenv_redact.php
RC_PTV=$?

: > /tmp/php-guard-rules-ptv0.txt
: > /tmp/php-guard-whitelist-ptv0.txt

run_with_gdb "putenv redaction disabled" \
  env GUARD_PTV_NO_REDACT=1 \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.redact_putenv=0 \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-ptv0.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-ptv0.txt \
      -d guard.log_file=/tmp/php-guard-ptv0.log \
      tests/test_putenv_redact.php
RC_PTV0=$?

# ---- cached log fd + rotation detection (includes ~2 s sleep) ----
run_with_gdb "log rotation" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d guard.log_file=/tmp/php-guard-rot.log \
      tests/test_log_rotation.php
RC_ROT=$?

# ---- request_id format (boot segment + getrandom) ----
run_with_gdb "request id" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d guard.log_file=/tmp/php-guard-rid.log \
      tests/test_request_id.php
RC_RID=$?

# ---- guard.log_buffer: opt-in buffered LOG writes ----
# Run WITHOUT -d guard.log_buffer: the parent verifies the default (0 =
# synchronous writes) in its own process and runs every buffered
# scenario in a child PHP that pauses mid-request while the parent
# inspects the log (includes ~2 s sleep for the rotation revalidation).
run_with_gdb "log_buffer (opt-in)" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d 'guard.policy_dir=' \
      -d guard.log_file=/tmp/php-guard-logbuf.log \
      tests/test_log_buffer.php
RC_LOGBUF=$?

# ---- log_channel gating (syslog emits are best-effort) ----
run_with_gdb "syslog channel" \
  php $EXT -d guard.mode=log \
      -d guard.rules_file= \
      -d guard.log_channel=syslog \
      -d guard.log_file=/tmp/php-guard-sl.log \
      tests/test_syslog_channel.php
RC_SYSLOG=$?

# ---- guard.log_format=json: one JSON object per log line ----
: > /tmp/php-guard-rules-json.txt
: > /tmp/php-guard-whitelist-json.txt

run_with_gdb "JSON log format" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.log_format=json \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-json.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-json.txt \
      -d guard.log_file=/tmp/php-guard-json.log \
      tests/test_log_format_json.php
RC_JSON=$?

# ---- guard.include_filter: prefix/wrapper prefilter for include_hook ----
: > /tmp/php-guard-rules-incf.txt
: > /tmp/php-guard-whitelist-incf.txt

run_with_gdb "include_filter prefilter" \
  php $EXT -d guard.mode=log \
      $OWN \
      -d guard.include_hook=1 \
      -d "guard.include_filter=/tmp/,://" \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-incf.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-incf.txt \
      -d guard.log_file=/tmp/php-guard-incf.log \
      tests/test_include_filter.php
RC_INCF=$?

# ---- shell normalization: glob expansion + inline base64 decode ----
: > /tmp/php-guard-rules-norm.txt
: > /tmp/php-guard-whitelist-norm.txt

run_with_gdb "shell normalization (glob + base64)" \
  php $EXT -d guard.mode=block_pattern \
      $OWN \
      -d guard.allow_runtime_reload=1 \
      -d guard.rules_file=/tmp/php-guard-rules-norm.txt \
      -d guard.whitelist_file=/tmp/php-guard-whitelist-norm.txt \
      -d guard.log_file=/tmp/php-guard-norm.log \
      tests/test_shell_normalize.php
RC_NORM=$?

# ---- offline rule tester (guard.test_rule, CLI startup) ----
# The tester prints its report at RINIT and forces guard.mode=none; run
# it against a small rules file and verify the report's key lines.  The
# -d values are inner-quoted because they may contain '|' (PHP parses
# unquoted -d values as INI expressions).  The glob probe runs over a
# controlled directory with two known files, so the expected expansion
# (both matches, lexically sorted, space-joined) is deterministic on
# every filesystem — a system path like /b?n/c?t would depend on the
# host's /bin contents and readdir order.
#
# The -r payload must be NON-empty ('1;' — a no-op statement): PHP 7's
# CLI exits 254 when zend_eval_string_ex() fails, and compiling an empty
# string returns a NULL op_array on PHP 7.0-7.4 (Zend compile_string
# has an explicit Z_STRLEN==0 early return; PHP 8 ignores the eval
# result in the CLI and exits 0 either way).  The exit-0 assertion below
# therefore also regression-tests this on every PHP version.
printf 'exec\t\\bcat\\b\n' > /tmp/php-guard-rules-tester.txt
printf 'exec\t^cat\n' > /tmp/php-guard-whitelist-tester.txt
TESTER_GLOB_DIR="/tmp/php-guard-tester-glob.$$"
rm -rf "$TESTER_GLOB_DIR"
mkdir -p "$TESTER_GLOB_DIR"
: > "$TESTER_GLOB_DIR/cut"
: > "$TESTER_GLOB_DIR/cat"

echo "::group::Rule tester (glob)"
php $EXT -d guard.mode=block_pattern \
    $OWN \
    -d guard.rules_file=/tmp/php-guard-rules-tester.txt \
    -d guard.whitelist_file=/tmp/php-guard-whitelist-tester.txt \
    -d "guard.test_rule=\"exec $TESTER_GLOB_DIR/c?t /etc/passwd\"" \
    -r '1;' | tee /tmp/php-guard-tester-glob.out
RC_TESTER1=${PIPESTATUS[0]}
grep -q "offline rule tester" /tmp/php-guard-tester-glob.out && \
grep -qF "normalized : $TESTER_GLOB_DIR/cat $TESTER_GLOB_DIR/cut /etc/passwd" \
  /tmp/php-guard-tester-glob.out && \
grep -q "BLOCK — rule" /tmp/php-guard-tester-glob.out || RC_TESTER1=1
echo "--- rule tester (glob) exit: $RC_TESTER1 ---"
echo "::endgroup::"

echo "::group::Rule tester (whitelist)"
php $EXT -d guard.mode=block_pattern \
    $OWN \
    -d guard.rules_file=/tmp/php-guard-rules-tester.txt \
    -d guard.whitelist_file=/tmp/php-guard-whitelist-tester.txt \
    -d 'guard.test_rule="exec cat /etc/passwd"' \
    -r '1;' | tee /tmp/php-guard-tester-wl.out
RC_TESTER2=${PIPESTATUS[0]}
grep -q "whitelist       : ALLOW" /tmp/php-guard-tester-wl.out || RC_TESTER2=1
echo "--- rule tester (whitelist) exit: $RC_TESTER2 ---"
echo "::endgroup::"

# ---- tools/test-rule.php wrapper (same engine, friendly CLI) ----
# Exercises the wrapper's plumbing end-to-end: --rules/--whitelist/--file
# passthrough, shell normalization in the engine, and a verdict computed
# from the passed whitelist (c'a't normalizes to cat, which the suite's
# whitelist ^cat then allows).  The exit-0 requirement covers the PHP 7
# -r exit-code regression again, on every PHP version.
echo "::group::tools/test-rule.php wrapper"
php tools/test-rule.php \
    --extension="$GUARD_SO" \
    --rules=/tmp/php-guard-rules-tester.txt \
    --whitelist=/tmp/php-guard-whitelist-tester.txt \
    --func=exec \
    --args="c'a't /etc/passwd" \
    --file=/var/www/html/uploads/shell.php \
    | tee /tmp/php-guard-wrapper.out
RC_WRAP=${PIPESTATUS[0]}
grep -q "offline rule tester" /tmp/php-guard-wrapper.out && \
grep -qF "rules      : /tmp/php-guard-rules-tester.txt" \
  /tmp/php-guard-wrapper.out && \
grep -qF "whitelist  : /tmp/php-guard-whitelist-tester.txt" \
  /tmp/php-guard-wrapper.out && \
grep -qF "file       : /var/www/html/uploads/shell.php" \
  /tmp/php-guard-wrapper.out && \
grep -qF "normalized : cat /etc/passwd" /tmp/php-guard-wrapper.out && \
grep -qF "whitelist       : ALLOW" /tmp/php-guard-wrapper.out || RC_WRAP=1
echo "--- rule tester wrapper exit: $RC_WRAP ---"
echo "::endgroup::"

# ---- examples/ starter rule packs load without warnings ----
# Every shipped pack must load through the real rule engine with zero
# load-time warnings (bad regex, unknown field, stray token) on every
# PHP version of the matrix.
echo "::group::examples rule packs"
RC_EXAMPLES=0
for exf in examples/*.rules.conf; do
    [ -f "$exf" ] || continue
    exwl="${exf/rules.conf/whitelist.conf}"
    php $EXT -d guard.mode=log \
        -d 'guard.policy_owner=*' -d 'guard.policy_group=*' \
        -d "guard.rules_file=$PWD/$exf" \
        -d "guard.whitelist_file=$PWD/$exwl" \
        -d 'guard.test_rule="exec ls"' -r '1;' > /tmp/php-guard-example.out 2>&1
    if grep -qiE "failed to compile|unknown field|malformed|stray token|unterminated" \
        /tmp/php-guard-example.out; then
        echo "example pack $exf produced load warnings:"
        grep -iE "failed to compile|unknown field|malformed|stray token|unterminated" \
            /tmp/php-guard-example.out
        RC_EXAMPLES=1
    fi
done
echo "--- examples rule packs exit: $RC_EXAMPLES ---"
echo "::endgroup::"

rm -rf "$TESTER_GLOB_DIR"

RC_TESTER=0
[ "$RC_TESTER1" -eq 0 ] && [ "$RC_TESTER2" -eq 0 ] && [ "$RC_WRAP" -eq 0 ] && \
[ "$RC_EXAMPLES" -eq 0 ] || RC_TESTER=1

echo "=== Result: SMOKE=$RC_SMOKE LOG=$RC_LOG LOGHIT=$RC_LOGHIT BA=$RC_BA BP=$RC_BP EMPTY=$RC_EMPTY RL=$RC_RL RLI=$RC_RLI NONE=$RC_NONE DIS=$RC_DIS POL=$RC_POL SYM=$RC_SYM ESC=$RC_ESC DEF=$RC_DEF OWNM=$RC_OWNM OWNW=$RC_OWNW ALLOW=$RC_ALLOW BYPASS=$RC_BYPASS FIELDS=$RC_FIELDS MRESET=$RC_MRESET PENV=$RC_PENV MAIL=$RC_MAIL IMAP=$RC_IMAP INC=$RC_INC ALOG=$RC_ALOG BTLOG=$RC_BTLOG RVARS=$RC_RVARS PTV=$RC_PTV PTV0=$RC_PTV0 ROT=$RC_ROT RID=$RC_RID LOGBUF=$RC_LOGBUF SYSLOG=$RC_SYSLOG JSON=$RC_JSON INCF=$RC_INCF NORM=$RC_NORM TESTER=$RC_TESTER ==="

[ "$RC_SMOKE"  -eq 0 ] && \
[ $RC_LOG   -eq 0 ] && \
[ $RC_LOGHIT -eq 0 ] && \
[ $RC_BA    -eq 0 ] && \
[ $RC_BP    -eq 0 ] && \
[ $RC_EMPTY -eq 0 ] && \
[ $RC_RL    -eq 0 ] && \
[ $RC_RLI   -eq 0 ] && \
[ $RC_NONE  -eq 0 ] && \
[ $RC_DIS   -eq 0 ] && \
[ $RC_POL   -eq 0 ] && \
[ $RC_SYM   -eq 0 ] && \
[ $RC_ESC   -eq 0 ] && \
[ $RC_DEF   -eq 0 ] && \
[ $RC_OWNM  -eq 0 ] && \
[ $RC_OWNW  -eq 0 ] && \
[ $RC_ALLOW  -eq 0 ] && \
[ $RC_BYPASS -eq 0 ] && \
[ $RC_FIELDS -eq 0 ] && \
[ $RC_MRESET -eq 0 ] && \
[ $RC_PENV   -eq 0 ] && \
[ $RC_MAIL   -eq 0 ] && \
[ $RC_IMAP   -eq 0 ] && \
[ $RC_INC    -eq 0 ] && \
[ $RC_ALOG   -eq 0 ] && \
[ $RC_BTLOG  -eq 0 ] && \
[ $RC_RVARS  -eq 0 ] && \
[ $RC_PTV    -eq 0 ] && \
[ $RC_PTV0   -eq 0 ] && \
[ $RC_ROT    -eq 0 ] && \
[ $RC_RID    -eq 0 ] && \
[ $RC_LOGBUF -eq 0 ] && \
[ $RC_SYSLOG -eq 0 ] && \
[ $RC_JSON   -eq 0 ] && \
[ $RC_INCF   -eq 0 ] && \
[ $RC_NORM   -eq 0 ] && \
[ $RC_TESTER -eq 0 ]
