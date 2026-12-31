#!/usr/bin/env bash
# tests/memory-check.sh — valgrind leak check of a built guard.so,
# attributing every definite/indirect leak to the component that caused
# it (only leaks whose backtrace contains a guard_* or hook_* frame fail
# the run — leaks from PHP itself are PHP's business).
#
# Usage: tests/memory-check.sh <path/to/guard.so>
#
# The `php` binary is taken from PATH.  valgrind is required.
#
# The rules file is populated before the run so the getline() loop body
# in the rules loader actually executes (an empty file returns -1 from
# getline on the first call, the loop is skipped and free(line) is never
# exercised).
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$REPO_DIR"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 1 ]] || fail "Usage: tests/memory-check.sh FILE.so"
GUARD_SO="$1"
[[ -f "$GUARD_SO" ]] || fail "guard.so not found: $GUARD_SO"
command -v php >/dev/null 2>&1 || fail "php not found on PATH"
command -v valgrind >/dev/null 2>&1 || fail "valgrind not found on PATH"

RULES_FILE=/tmp/php-guard-rules-valgrind.txt
printf 'exec\t^never-matches$\n*\tZZZ\n' \
  > "$RULES_FILE"

VALGRIND_LOG=/tmp/valgrind.log
USE_ZEND_ALLOC=0 valgrind \
  --leak-check=full \
  --show-leak-kinds=definite,indirect \
  --num-callers=30 \
  --log-file="$VALGRIND_LOG" \
  php -d extension="$GUARD_SO" \
      -d guard.mode=block_pattern \
      -d guard.policy_owner='*' \
      -d guard.policy_group='*' \
      -d guard.rules_file="$RULES_FILE" \
      -d guard.allow_runtime_reload=1 \
      -r 'guard_reload(); guard_reload(); guard_reload(); echo "ok\n";' \
  >/dev/null 2>&1 || true

python3 - "$VALGRIND_LOG" <<'PY'
import sys, re

header_re = re.compile(
    r'^==\d+==\s+\d[\d,]*\s+bytes?\s+in\s+\d[\d,]*\s+blocks?\s+'
    r'(?:are|is)\s+(?:definitely|indirectly)\s+lost\s+in\s+loss\s+record'
)
# Frame line for a function defined in guard.c.  All symbols in
# guard.c are named guard_* or hook_*; an inlined guard_ helper
# still shows up under its guard_ caller.
frame_re = re.compile(
    r'^==\d+==\s+(?:at|by)\s+0x[0-9A-Fa-f]+:\s+'
    r'(?:guard_|hook_)\w+\s*\('
)

bad = []
current = []
in_record = False
is_bad = False
total_records = 0

for line in open(sys.argv[1]):
    if header_re.match(line):
        if in_record:
            total_records += 1
            if is_bad:
                bad.append(''.join(current))
        current = [line]
        in_record = True
        is_bad = False
    elif in_record:
        current.append(line)
        if frame_re.match(line):
            is_bad = True
    # lines before the first leak record (HEAP SUMMARY, Command:)
    # are ignored

if in_record:
    total_records += 1
    if is_bad:
        bad.append(''.join(current))

if bad:
    for rec in bad:
        print(rec, end='')
    print(f"FAIL: {len(bad)} leak record(s) attributed to guard_",
      file=sys.stderr)
    sys.exit(1)

print(f"OK: {total_records} leak record(s), none from guard_")
PY
