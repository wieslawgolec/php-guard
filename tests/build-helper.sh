#!/usr/bin/env bash
set -euo pipefail
unset MODE
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tmp_real=$(realpath -e -- "$tmp") && tmp=$tmp_real || exit 1
bin="$tmp/bin"
mkdir -p "$bin"
cp "$repo/build.sh" "$tmp/build.sh" && chmod -x "$tmp/build.sh"
: > "$tmp/guard.c"; : > "$tmp/guard_log.c"; : > "$tmp/guard_policy.c"
: > "$tmp/guard_rules.c"
: > "$tmp/guard_internal.h"; : > "$tmp/guard_log.h"
: > "$tmp/guard_policy.h"; : > "$tmp/guard_rules.h"; : > "$tmp/config.m4"

cat > "$bin/phpize8.2" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
v="${0##*phpize}"
[[ "$(basename "$PWD")" == "php$v" ]] || exit 2
cat > configure <<'CFG'
#!/usr/bin/env bash
set -euo pipefail
v="$(basename "$PWD")"; v="${v#php}"
en=0; cfg=""
for a in "$@"; do
    case "$a" in
        --enable-guard) en=1 ;;
        --with-php-config=*) cfg="${a#*=}" ;;
    esac
done
[[ "$en" -eq 1 ]] || exit 3
[[ "$cfg" == "php-config$v" || ( "$cfg" == /* && "${cfg##*/}" == "php-config$v" ) ]] || exit 4
[[ "${MODE:-ok}" != "cfg_fail" ]] || exit 6
CFG
chmod +x configure
EOF
cp "$bin/phpize8.2" "$bin/phpize8.3"

cat > "$bin/make" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${MODE:-ok}" in
    ok) mkdir -p modules && : > modules/guard.so ;;
    missing) mkdir -p modules ;;
    fail) exit 7 ;;
esac
EOF

printf '#!/usr/bin/env bash\nexit 0\n' > "$bin/php-config8.2"
cp "$bin/php-config8.2" "$bin/php-config8.3"
printf '#!/usr/bin/env bash\necho 1\n' > "$bin/nproc"
chmod +x "$bin/"*
export PATH="$bin:$PATH"

fail() { echo "FAIL: $*" >&2; exit 1; }
rc=0
bash "$tmp/build.sh" 8.3 bad >"$tmp/o" 2>"$tmp/e" || rc=$?
[[ "$rc" -eq 2 ]] || fail "invalid version: expected 2, got $rc"
grep -Fq "invalid PHP version 'bad'" "$tmp/e" || fail "missing diagnostic for bad"
[[ ! -e "$tmp/build" ]] || fail "build directory created before validation"

link_dir="$tmp/link dir"
outside_dir="$tmp/outside"
so="$tmp/build/php8.2/modules/guard.so"
mkdir -p "$link_dir" "$outside_dir"
ln -s "../build.sh" "$link_dir/build-link.sh"
out="$(cd "$outside_dir" && bash "$link_dir/build-link.sh" 8.2)"
[[ -f "$so" ]] || fail "symlink run: missing $so"
grep -Fxq "OK: $so" <<< "$out" || fail "symlink run: missing OK line for 8.2"
[[ ! -e "$link_dir/build" ]] || fail "symlink run: stray build under link dir"
[[ ! -e "$outside_dir/build" ]] || fail "symlink run: stray build under cwd"
rm -rf -- "$tmp/build"

out="$(bash "$tmp/build.sh" 8.2 8.3)"
for v in 8.2 8.3; do
    so="$tmp/build/php$v/modules/guard.so"
    [[ -f "$so" ]] || fail "missing $so"
    grep -Fxq "OK: $so" <<< "$out" || fail "missing OK line for $v"
done

if MODE=missing bash "$tmp/build.sh" 8.2 >"$tmp/o" 2>"$tmp/e"; then fail "expected failure without guard.so"; fi
grep -q "guard.so" "$tmp/e" || fail "missing guard.so error"
rc=0; MODE=fail bash "$tmp/build.sh" 8.2 >/dev/null 2>&1 || rc=$?; [[ "$rc" -eq 7 ]] || fail "make exit=$rc"
rc=0; MODE=cfg_fail bash "$tmp/build.sh" 8.2 >/dev/null 2>&1 || rc=$?; [[ "$rc" -eq 6 ]] || fail "cfg exit=$rc"

echo "PASS"
