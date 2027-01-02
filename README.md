# php-guard

[![CI](https://github.com/wieslawgolec/php-guard/actions/workflows/test.yml/badge.svg)](https://github.com/wieslawgolec/php-guard/actions/workflows/test.yml)
[![PHP](https://img.shields.io/badge/php-7.0%20%E2%80%93%208.7-777BB4.svg)](#supported-php-versions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/tag/wieslawgolec/php-guard?include_prereleases&sort=semver)](https://github.com/wieslawgolec/php-guard/tags)

A PHP extension that hooks the dangerous builtins (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`, `mb_send_mail`, `imap_open`) and `eval()`, **logs every call** with full request context, and can **block** them with configurable regex rules. Works on PHP 7.0 through 8.7, NTS and ZTS.

## 30-second quick start

```bash
# Ubuntu 22.04 / 24.04 / 26.04 (see below for 20.04 and other options)
sudo apt-get install php8.6-guard        # match your PHP version

php -m | grep guard                       # verify the extension is loaded
php -i | grep guard.log_file              # where the log goes
sudo tail -f /var/log/php8.6-guard.log    # watch it record calls (mode=log is the default)
```

Install a first rule and see a block:

```bash
echo -e 'exec\t\\bwhoami\\b' | sudo tee -a /etc/php-guard/8.6/rules.conf
php -d guard.mode=block_pattern -r 'exec("whoami");'
# Fatal error: ... exec() blocked by rule '\bwhoami\b'  — and a BLOCK line lands in the log
```

Test the rule offline before it ever sees production traffic:

```bash
php tools/test-rule.php --func=exec --args="w'h'o'a'm'i" \
    --rules=/etc/php-guard/8.6/rules.conf
```

<details>
<summary><strong>APT repository setup (one-time) & Ubuntu 20.04 notes</strong></summary>

```bash
sudo bash -c '
set -e
REPO_URL="https://wieslawgolec.github.io/php-guard-apt"
KEYRING="/usr/share/keyrings/php-guard.gpg"
LIST="/etc/apt/sources.list.d/php-guard.list"
. /etc/os-release
ARCH="$(dpkg --print-architecture)"
mkdir -p /usr/share/keyrings
curl -fsSL "${REPO_URL}/KEY.gpg" | gpg --dearmor -o "${KEYRING}"
chmod 0644 "${KEYRING}"
echo "deb [signed-by=${KEYRING} arch=${ARCH}] ${REPO_URL} ${VERSION_CODENAME} main" > "${LIST}"
apt-get update
'
```

The package is named `phpX.Y-guard` (e.g. `php8.6-guard`) and provides the virtual package `php-guard`. It installs `guard.so`, enables the extension via `phpenmod`, and places a hardened default `rules.conf` under `/etc/php-guard/<version>/`.

**Ubuntu 20.04 (focal):** no apt archive publishes recent PHP for focal anymore (ondrej/sury stopped in June 2025), so the release pipeline builds every PHP version from the official php.net sources — see [`tools/build-php-source.sh`](tools/build-php-source.sh). A focal package pairs with Ubuntu's own `php7.4` packages, or with a PHP ≥ 8.1 built from source (the extension-directory layout matches). Details in the [APT guide](docs/APT-INSTALL.md).

</details>

Other installation paths: [PECL / PIE](#installation), [build from source](#installation), or [the signed APT repository](docs/APT-INSTALL.md).

## What it looks like

Hunting mode — `guard.mode=log` + `guard.backtrace_log=1` — records every hooked call with the include chain that led to it (a webshell `include` is visible as the frame before the call):

```text
[2026-12-31T16:09:32.926Z] | 17868 | e39e16ce292d43a1-2045b36da170605d-17868-1798733372926188620-0 | 203.0.113.7 | www.example.com | /profile | POST | Mozilla/5.0 | shell_exec | c'a't /etc/hostname | /var/www/html/uploads/avatar.jpg.php:14 | LOG		include@/var/www/html/index.php:42 \x3e\x3e shell_exec@/var/www/html/uploads/avatar.jpg.php:14
```

That `c'a't` still gets *matched* against your plain `cat` rules: for the process functions, guard also evaluates a **shell-normalized** copy of the arguments (quotes stripped, `${IFS}` expanded, ANSI-C escapes decoded, path globs expanded, and encoded payloads decoded whenever the command chain contains a decoder — `base64`/`base32`/hex pipes, nested layers, `gunzip`/`zcat` blobs, `rev`, and the string literals inside `python -c` / `perl -e` / `php -r` one-liners).

A blocked exploit — `guard.mode=block_pattern` + `guard.log_request_vars=1` — with the request payload captured and secrets redacted to a paste-able ERE shape:

```text
[2026-12-31T16:09:32.937Z] | 17878 | e39e16ce292d43a1-88340a91d5856a1b-17878-1798733372936804410-0 | 203.0.113.7 | www.example.com | /uploads/avatar.jpg.php | POST | Mozilla/5.0 | exec | cat /etc/passwd | /var/www/html/uploads/avatar.jpg.php:21 | BLOCK	\\bcat\\b	exec@/var/www/html/uploads/avatar.jpg.php:21	GET[cmd=cat /etc/passwd] POST[api_token=[a-z0-9]{32}]	https://www.example.com/profile
```

Note `api_token=[a-z0-9]{32}` — the token value never reaches the log, and the shape can be pasted straight into a whitelist rule.

Field order: `timestamp | pid | request_id | ip | host | uri | method | user-agent | function | escaped args | file:line`, then tab-separated `action`, `rule`, `backtrace`, `request_vars`, `referer`. Set `guard.log_format=json` and the same event is one typed JSON object per line, ready for Filebeat/Vector/fluent-bit or a SIEM:

```json
{"ts":"2026-12-31T16:09:32.945Z","pid":17884,"request_id":"e39e16ce292d43a1-723b660070245ac9-17884-1798733372945171828-0","ip":"203.0.113.7","host":"www.example.com","uri":"/uploads/avatar.jpg.php","method":"POST","user_agent":"Mozilla/5.0","func":"exec","args":"cat /etc/passwd","file":"/var/www/html/uploads/avatar.jpg.php","line":21,"action":"BLOCK","rule":"\\bcat\\b","backtrace":null,"request_vars":"GET[cmd=cat /etc/passwd] POST[api_token=[a-z0-9]{32}]","referer":"https://www.example.com/profile"}
```

## Core modes

`guard.mode` (php.ini / FPM pool, overridable per directory via `guard.policy_dir`):

| Mode | Behavior | Recommended use case |
|------|----------|----------------------|
| `log` *(default)* | Logs every hooked call, never blocks. | Safe initial deployment & threat hunting (`guard.backtrace_log=1`). |
| `block_pattern` | Blocks calls matching `rules.conf`, unless `whitelist.conf` matches. | Production apps that legitimately need limited shell/eval access. |
| `block_all` | Blocks every hooked call **before** any regex — the only mode not bypassable by argument obfuscation. | Uploads folders, static sites, strict hardening (via directory policies). |
| `disabled` / `none` | Extension loaded, hooks inactive. | Temporarily pausing enforcement without restarting PHP-FPM. |

Fail-closed defaults: `block_pattern` with no usable rules **blocks** (`guard.empty_rules_action=block`), and oversize arguments are blocked, not passed.

## Key highlights

- **Hooks & policies** — 13 dangerous functions + `eval()`, log-only visibility hooks for `include`/`require` and `error_log()`, and a secure per-directory policy system (longest-prefix match, loaded at MINIT with `O_NOFOLLOW` + ownership checks).
- **A rule engine, not just grep** — POSIX ERE (or PCRE2 with JIT, auto-detected at build time), per-function indexing, ANDed field conditions (`file=`, `backtrace_file=`, `header.<Name>=`, `user_agent=`), and per-rule `action=log` for staged rollouts from log to block without gambling the ruleset.
- **Obfuscation resistance** — the process functions are matched again against a shell-normalized copy of the arguments: quote stripping (`c'a't`), `${IFS}`, ANSI-C `$'…'` escapes, filesystem glob expansion (`/b?n/c?t` → `/bin/cat`), and payload decoding for the common loader chains — `base64 -d` (single or nested), `openssl … -d -base64`, `base32 -d`, `xxd -r -p`, `base64 -d | gunzip` (zlib build), `rev`, and the inline payloads of `python -c`, `perl -e` and `php -r`.
- **No per-request syscalls when you opt in** — with `guard.reload_interval=N` the rules `mtime` check and the policy-path lookup run at most once per N seconds per worker, so a clean request's `RINIT` makes no guard syscall at all; `guard_reload()` stays immediate.
- **Forensic logging** — text or JSON lines, ISO-8601 UTC ms timestamps, request IDs unique across hosts and boots, backtraces, `$_GET/$_POST/$_COOKIE` capture on BLOCK with secret values redacted to ERE shapes, and `[cli:user=…,script=…,parent=…]` context for console/cron runs.
- **Alerting & integrations** — an async webhook notifier daemon (WeCom, Slack, Discord, or generic JSON) with dedup/batching/rate limits, a syslog/journald channel for BLOCK events, and a shipped fail2ban filter.
- **Hardened by default** — fail-closed empty rules, per-request line / log-size / argument-length caps, hardened rule/whitelist/policy loading, ZTS-safe, PHP 7.0–8.7.

Deep dives for all of the above: the **[documentation](docs/)** (English, Polish, Chinese).

## Testing rules offline

`tools/test-rule.php` dry-runs a payload against your real rules and whitelist — raw and normalized arguments, every matching entry, and the verdict each mode would produce. Nothing is blocked, nothing is logged:

```bash
php tools/test-rule.php \
    --rules=examples/wordpress.rules.conf \
    --whitelist=examples/wordpress.whitelist.conf \
    --func=exec \
    --args="c'u'rl http://10.0.0.1/x" \
    --file=/var/www/html/upload.php
```

Under the hood it is the extension's own engine (`guard.test_rule`), running in a fresh CLI process. See the documentation for the INI-level interface and the exact report format.

## Starter rule packs

[`examples/`](examples/) ships curated, commented rulesets — deploy `block_pattern` from one of these instead of a blank file:

- [`wordpress.rules.conf`](examples/wordpress.rules.conf) — blocks execution from `wp-content/uploads/`, network/staging tools, webshell staples; whitelists `wp_mail()` and core paths.
- [`laravel-symfony.rules.conf`](examples/laravel-symfony.rules.conf) — no shell from web-reached app paths; `artisan` / `bin/console` allowed via `file=` conditions.
- [`paranoid-read-only.rules.conf`](examples/paranoid-read-only.rules.conf) — for servers that should never spawn a process: every sink blocked, defence-in-depth patterns for network tools, interpreters, `/dev/tcp`, encoders, persistence.

Adjust the paths, dry-run each change with `tools/test-rule.php`, and keep the files under operator-only ownership (guard refuses world-writable / wrong-owner rule files by default).

## Rule grammar

The same grammar applies to `guard.rules_file` and `guard.whitelist_file`:

```
<function> <args-regex> [field=pattern ...] [action=log|block]
```

- `<function>` — hooked function name, or `*` (any function).
- `<args-regex>` — POSIX ERE against the stringified arguments; `*` or empty matches anything. Quote patterns containing spaces.
- `field=pattern` — optional ANDed conditions: `header=<glob>`, `header.<Name>=<glob>`, `user_agent=<glob>`, `file=<glob>`, `backtrace_file=<glob>`. A value of exactly `*` is a no-op.
- `action=log` — record the matched rule but never block; a matching blocking rule still wins regardless of order.

```ini
exec        \b(rm|curl|wget)\b
*           \beval\b        header.referer=*  action=log
exec        .*              file=/var/www/cron/*     user_agent=*
```

Full grammar, stringification rules, and the shell-normalization details: the [documentation](docs/php-guard-documentation-en.md).

## Security model

**php-guard is a detection and friction layer, not a sandbox.** It is not a replacement for `disable_functions`, `open_basedir`, or a WAF. Recommended posture:

1. Directory policies with `guard.mode=block_all` for any path that doesn't legitimately need shell/eval (uploads, user-writable dirs).
2. `disable_functions` in the FPM pool for functions that must never exist.
3. Treat `block_pattern` as best-effort — regexes on stringified arguments are bypassable in principle.
4. Keep `guard.allow_runtime_reload=0` and treat rule/whitelist/policy files as trusted computing base.

Known uncovered sinks: `FFI` (with `ffi.enable=true`); `include`/`require` of attacker-controlled files is visibility-only (`guard.include_hook`). `mail()`/`mb_send_mail()` (sendmail argument injection) and `imap_open()` (CVE-2018-19518) are hooked. Details in the [documentation](docs/php-guard-documentation-en.md#security-considerations).

## Installation

**PECL / PIE** (the extension carries `package.xml` and `composer.json`):

```bash
pecl install guard          # or: pickle install package.xml
pie install wieslawgolec/php-guard   # PHP 8.1+ toolchain
```

**Build from source** (multi-version helper):

```bash
chmod +x build.sh && ./build.sh          # or: ./build.sh 8.1 8.6
sudo cp build/php8.6/modules/guard.so "$(php-config8.6 --extension-dir)/"
echo "extension=guard.so" | sudo tee /etc/php/8.6/mods-available/guard.ini
sudo phpenmod -v 8.6 guard
```

Rule matching uses libpcre2-8 (JIT) when the build host provides it — the same library PHP 7.3+ already links on distro builds, usually faster than glibc's `regexec()` at no extra footprint. Without it (or with `--disable-guard-pcre2`) the extension falls back to the unchanged POSIX engine; `php -i` shows which one is active.

**Optional webhook notifier** (WeCom / Slack / Discord / generic JSON) as an opt-in systemd service:

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
# edit /etc/php-guard/8.6/notifier.env, then:
sudo python3 /etc/php-guard/8.6/guard-notifier.py --test
sudo systemctl enable --now php8.6-guard-webhook-notifier
```

The notifier daemon tails the guard log asynchronously — it adds nothing to the PHP request path and parses both the text and JSON log formats.

## Supported PHP versions

PHP 7.0 through 8.7 (including current git master), NTS and ZTS. CI runs the full functional suite on every version; the Ubuntu 20.04 rows build each PHP from source with the project's own helper.

## Documentation

- [English documentation](docs/php-guard-documentation-en.md) · [polska dokumentacja](docs/php-guard-documentation-pl.md) · [中文文档](docs/php-guard-documentation-zh.md)
- [APT installation guide](docs/APT-INSTALL.md) · [illustrated mode overview](docs/illustrated-guide.md)

Covers: every configuration directive, directory policies, the rule grammar and field conditions, both log formats, performance notes, security considerations, and notifier setup.

## Repository contents

| Task | Start here | How to check |
| --- | --- | --- |
| Change the extension or build configuration | [`guard.c`](guard.c), [`config.m4`](config.m4) | [`.github/workflows/test.yml`](.github/workflows/test.yml) |
| Build helpers | [`build.sh`](build.sh), [`Makefile`](Makefile) | `bash tests/build-helper.sh`, `bash tests/make-build.sh` |
| PHP source builder (Ubuntu 20.04) | [`tools/build-php-source.sh`](tools/build-php-source.sh) | `bash tests/php-source-helper.sh` |
| PHP-FPM and Apache | [Docker smoke test](tests/sapi-smoke.sh) | `bash tests/sapi-smoke.sh 8.3` (needs Docker) |
| Ubuntu packages | [`tools/package.sh`](tools/package.sh) | `bash tools/package.sh --source 8.3` then `bash tests/check-deb.sh pkg/*.deb 8.3` |
| Webhook notifications | [`guard-notifier.py`](guard-notifier.py) | `python3 guard-notifier.py --check` |
| Test rules offline | [`tools/test-rule.php`](tools/test-rule.php) | see [Testing rules offline](#testing-rules-offline) |
| Starter rulesets | [`examples/`](examples/) | loaded warning-free by the functional suite |

## Development

- `make hooks` — per-clone setup for the clang-format pre-commit hook (changed lines only).
- `make` builds for every detected PHP version; CI runs `tests/functional-suite.sh` on PHP 7.0–8.7, NTS and ZTS, with the PCRE2 and POSIX rule engines.
- The functional suite self-verifies the offline tester, the wrapper, and that every `examples/` pack loads without warnings.

## Support the project

- **GitHub Sponsors:** [github.com/sponsors/wieslawgolec](https://github.com/sponsors/wieslawgolec)
- **Buy Me a Coffee:** [buymeacoffee.com/wieslawgolec](https://buymeacoffee.com/wieslawgolec)

## License

MIT — see [LICENSE](LICENSE).
