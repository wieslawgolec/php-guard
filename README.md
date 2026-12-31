# php-guard

**php-guard** is a PHP extension that hooks a set of dangerous functions and `eval()`, logs every call, and can optionally block them according to configurable POSIX Extended Regular Expression rules.  
It supports PHP 7.0 through 8.7 (including the current git master).

**Current version:** 0.0.5-alpha

## Table of contents

- [Features](#features)
- [Sample log output](#sample-log-output)
- [Configuration quick reference](#configuration-quick-reference)
- [Supported PHP versions](#supported-php-versions)
- [Documentation](#documentation)
- [Security model](#security-model)
- [Rule grammar](#rule-grammar-rulesconf--whitelistconf)
- [Quick start](#quick-start)
- [Repository contents](#repository-contents)
- [Development](#development)
- [Support the project](#support-the-project)
- [License](#license)

## Features

- Hooks dangerous functions: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`, `mb_send_mail`, `imap_open` (when the imap extension is loaded), and `eval()`.
- **Log-only visibility hooks** (off by default): `guard.include_hook=1` records `include`/`require` of attacker-controlled paths (stream wrappers such as `php://filter`, `/tmp` staging) in the guard log — the log line shows *which* attacker path got executed; `guard.error_log_hook=1` records `error_log()` calls. Both never block, so they cannot take down a busy application. `guard.include_filter` (new) narrows the include hook to configured prefixes/wrappers, so framework-heavy apps pay a few `strncmp` calls per include instead of the full hook body.
- Operating modes: `log`, `block_all` (unconditionally blocks before any regex — the only bypass-resistant mode), `block_pattern`, plus explicit `none`/`disabled`.
- Secure directory policy system (`guard.policy_dir`) for per-path overrides (longest prefix match; loaded at MINIT with ownership checks and `O_NOFOLLOW`).
- **Per-rule `action=log`**: mark individual rules as log-only for a staged rollout from `log` to `block_pattern` — a matching `action=log` rule records its rule text and allows the call, but never shadows a blocking rule (blocking always wins, regardless of rule order).
- **Extended rule / whitelist syntax**: optional `field=pattern` conditions after the function and argument pattern. Supported fields: `file`, `backtrace_file`, `header`, `header.<Name>`, `user_agent`. Glob wildcards (`*`) and quoted values supported. Conditions are ANDed. Fully backward compatible with classic two-token rules.
- **Shell-normalized matching**: for the process-execution functions (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) rules are also evaluated against a shell-normalized copy of the arguments — quotes stripped, `\x`/octal and `$'…'` ANSI-C escapes decoded, `${IFS}`/`$IFS` expanded, unquoted newlines/tabs folded — so `c'a't` and `cat${IFS}` obfuscations still hit plain rules. New in 0.0.5, in the same single cold-path pass: **wildcard globs in absolute path words are expanded against the filesystem** (`/b?n/c?t` → `/bin/cat`) and **inline base64 payloads are decoded when the command pipes through `base64 -d`**, so rules match what the shell actually executes.
- **PCRE2 (JIT) rule matching** (new, auto-detected at configure time): when libpcre2-8 is available — the same library PHP 7.3+ already loads on distro builds — rules compile through `pcre2_compile()` + `pcre2_jit_compile()`, usually faster than glibc's `regexec()` with no extra library footprint. `--disable-guard-pcre2` (or a host without the header) keeps the unchanged POSIX ERE path; the active engine shows in `php -i`.
- **Structured JSON logging** (`guard.log_format=json`, new): one JSON object per log line with the same fields as the text format, typed — for log shippers (Filebeat/Vector/fluent-bit) and SIEM pipelines. `text` (default) keeps the historic byte layout.
- **Offline rule tester** (`guard.test_rule`, new, CLI/phpdbg only): prints, at request startup, which loaded rules and whitelist entries match a sample call (raw and shell-normalized) plus the verdict each mode would produce — a dry run for staging `block_pattern` rollouts. Refused with a warning on web SAPIs; a stray `php.ini` entry can never disable guard on a production pool.
- Bounded array rendering: array arguments render as `[elem1 elem2 …]` (up to 8 elements) instead of opaque `<array>`, making `proc_open('/bin/sh','-c',$cmd)` and `pcntl_exec` argv visible to rules. String keys render as `key=value`, so env maps like `proc_open(..., ['LD_PRELOAD' => $path])` are visible to rules too.
- Configurable behaviour when no usable rules exist in `block_pattern` mode (`guard.empty_rules_action`, **default `block`** — fail-closed).
- Per-request log line cap (`guard.max_log_lines_per_request`, default 1000) with a single `TRUNCATED` line.
- Log file size cap (`guard.max_log_size`, default 100 MiB); skips writes with a warning until rotated.
- **Argument length cap** (`guard.max_arg_length`, default 64 KiB) — bounds the string used for regex matching and logging; in blocking modes an oversize capture is blocked with the synthetic rule `(oversize_args)` (fail-closed), and logged captures are truncated with an explicit ` ...[guard:TRUNCATED]` marker.
- **`guard.log_request_vars=1`**: BLOCK lines capture `$_GET`/`$_POST`/`$_COOKIE` (the exploit payload usually lives there) with secret-looking keys redacted to an **ERE shape of the value** (e.g. `password=[a-z0-9]{7}`, `[0-9a-f]{32}` for hex tokens, a full three-segment shape for JWTs) — paste it straight into a whitelist rule — and the field bounded by `guard.max_arg_length`. Paid only when a block fires.
- **`guard.redact_putenv=1` (default)**: `putenv()` arguments carry secrets too (`LD_PRELOAD`, SMTP passwords, API keys handed to child processes). When the variable name looks secret, the logged value is replaced by the same ERE shape (`SECRET=[A-Za-z0-9]{24}`); matching still sees the raw argument, so rules are unaffected. Set `guard.redact_putenv=0` to log values verbatim.
- CLI context in logs: `[cli:user=…,script=…,parent=…]` for `cli`/`phpdbg` SAPIs (with `guard.backtrace=1` or `guard.backtrace_log=1`).
- **`guard.backtrace_log=1`**: frame list on every logged line, not only BLOCK — the hunting mode for the default `mode=log` deployment, where the include chain that led to a webshell call matters most. Timestamps are ISO-8601 UTC with millisecond precision for unambiguous correlation with access logs/journald.
- `guard_reload()` gated behind `guard.allow_runtime_reload` (default `0`).
- Startup warnings for uncovered sinks (`ffi.enable=true`, `imap`, `mailparse`, and `mail()`'s sendmail argument-injection surface).
- Optional separate allow-log file.
- Automatic rules reload when the rules or whitelist file mtime changes (checked in RINIT).
- Rules, whitelist, and policy files are loaded through a hardened path: `O_NOFOLLOW`, owner/group checks (`guard.policy_owner`/`guard.policy_group`), refusal of world-writable and non-regular files, 4 MiB size limit.
- Thread-safe rule access on ZTS builds.
- **Syslog/journald channel** (`guard.log_channel=syslog|both`): BLOCK events also go to syslog (`php-guard`, `LOG_AUTH`/`LOG_PID`) where `journalctl` and existing infra see them — pairs with the shipped **fail2ban filter**, installed per PHP version as `/etc/fail2ban/filter.d/php<version>-guard.conf`, to ban hosts producing guard BLOCK events.
- Optional **webhook notifier** (WeCom, Slack, Discord, generic JSON — new in 0.0.5) with deduplication, batching, rate-limit handling, source labelling (`src: …`), secret redaction, and webhook host allow-listing. **Ships as an opt-in Ubuntu systemd service**: the package carries the raw material under `/usr/share/php-guard/<ver>/`, and `install-notifier.sh` installs the script + sample config into `/etc/php-guard/<ver>/` plus a **disabled** `php<ver>-guard-notifier.service` unit; the notifier script has a `--test` mode (send a test message to every configured webhook) and an offline `--check` mode, `PHPGUARD_LOG` accepts a comma-separated list of log files with wildcards (covers CLI PHP runs by normal users, whose guard log is not the global file), per-channel function filters (`LOG_FUNC_FILTER` / `BLOCK_FUNC_FILTER`) and whitelist/blacklist hit filtering for LOG notices (`LOG_HIT_FILTER`) can narrow the LOG/BLOCK channels without ever silencing them, every notice, `--check` and `--test` reports the php-guard version (templated from `guard.c`), messages can be switched between English, Chinese (中文) and Polish (polski) via `NOTIFIER_LANG` / `--lang`, and an unconfigured service cannot restart-loop (exit code 2 + `RestartPreventExitStatus=2`).

## Sample log output

The fastest way to understand what php-guard records is a real log line. With the defaults
(`guard.mode=log`, text format), a webshell calling `exec()` produces:

```text
[2026-12-24T15:00:00.123Z] | 12345 | 3f1c2a4b9d0e5f6a-1703250000123456789abcdef-12345-1703250000123456-0 | 192.168.1.100 | example.com | /uploads/shell.php | POST | Mozilla/5.0 | exec | cat /etc/passwd, 1 | /var/www/html/uploads/shell.php:42 | LOG
```

A blocked call in `block_pattern` mode with backtrace, request variables (redacted to ERE shapes)
and referer enabled:

```text
[2026-12-24T15:00:01.987Z] | 12345 | 3f1c2a4b9d0e5f6a-…-12345-…-1 | 192.168.1.100 | example.com | /uploads/shell.php | POST | Mozilla/5.0 | exec | cat /etc/passwd, 1 | /var/www/html/uploads/shell.php:42 | BLOCK	\bcat\b	 include@/var/www/html/uploads/shell.php:10 >> exec@/var/www/html/uploads/shell.php:42	POST[cmd=cat /etc/passwd password=[a-z0-9]{7}]	https://example.com/admin.php
```

Fields, pipe-separated: `timestamp | pid | request_id | ip | host | uri | method | user_agent |
function | escaped arguments | file:line`, then tab-separated `action`, `rule`, `backtrace`,
`request_vars` (BLOCK lines with `guard.log_request_vars=1`) and `referer`.
Secret values never reach the log verbatim — the `password=[a-z0-9]{7}` above is the redaction
shape you can paste straight into a whitelist rule.

With `guard.log_format=json` the same event is one structured object per line (same fields,
typed; `null` for request fields a CLI run does not have):

```json
{"ts":"2026-12-24T15:00:01.987Z","pid":12345,"request_id":"3f1c2a4b9d0e5f6a-…","ip":"192.168.1.100","host":"example.com","uri":"/uploads/shell.php","method":"POST","user_agent":"Mozilla/5.0","func":"exec","args":"cat /etc/passwd, 1","file":"/var/www/html/uploads/shell.php","line":42,"action":"BLOCK","rule":"\\bcat\\b","backtrace":"include@/var/www/html/uploads/shell.php:10 >> exec@/var/www/html/uploads/shell.php:42","request_vars":"POST[cmd=cat /etc/passwd password=[a-z0-9]{7}]","referer":"https://example.com/admin.php"}
```

Both formats are parsed by the shipped notifier daemon; the JSON format is made for log shippers
(Filebeat/Vector/fluent-bit) and SIEM pipelines.

## Configuration quick reference

All directives are `PHP_INI_SYSTEM`. Defaults in parentheses.

| Directive | Meaning |
|-----------|---------|
| `guard.mode` | `log` (default) / `block_all` / `block_pattern` / `none` |
| `guard.rules_file` / `guard.whitelist_file` | rules / whitelist paths (`/etc/php-guard/<ver>/…`) |
| `guard.policy_dir` / `guard.policy_owner` / `guard.policy_group` | per-directory policy drop-ins (`policy.d`, `root`) |
| `guard.log_file` / `guard.allow_log_file` | main log / optional allow log (`/var/log/php<ver>-guard.log`, empty) |
| `guard.log_channel` | `file` / `syslog` / `both` (`file`) |
| `guard.log_format` | `text` / `json` (`text`) |
| `guard.log_request_vars` | capture `$_GET/POST/COOKIE` on BLOCK lines (off) |
| `guard.redact_putenv` | redact secret `putenv()` values in the log (on) |
| `guard.backtrace` / `guard.backtrace_log` | frame list on BLOCK / on every line (off) |
| `guard.include_hook` / `guard.include_filter` | include/require visibility hook (off) and its prefix/wrapper prefilter (empty = all paths checked) |
| `guard.error_log_hook` | `error_log()` visibility hook (off) |
| `guard.empty_rules_action` | `block_pattern` with no rules: `block` (default) / `log` / `allow` |
| `guard.max_log_lines_per_request` / `guard.max_log_size` / `guard.max_arg_length` | flood/size caps (1000 / 100 MiB / 64 KiB) |
| `guard.allow_runtime_reload` | expose `guard_reload()` (off) |
| `guard.test_rule` | offline rule tester, CLI/phpdbg only (off) |

See the [documentation](docs/) for the full reference with examples.

## Supported PHP Versions

PHP 7.0 through 8.7 (including the current git master). The extension is regularly tested against PHP 8.6 (GA) and 8.7 (git master).

## Documentation

Complete documentation is available in three languages.  
Choose the one that suits you:

- [English documentation](docs/php-guard-documentation-en.md)
- [Polish documentation](docs/php-guard-documentation-pl.md)
- [Chinese documentation](docs/php-guard-documentation-zh.md)

The documentation covers:

- Configuration directives (`php.ini`)
- Secure directory policies
- Rules and whitelist file format (classic + field conditions)
- Log format (text and JSON, including CLI context)
- Building and installing (single-version and multi-version)
- APT repository installation
- Performance considerations
- Security notes and known limitations
- Webhook notifier setup (WeCom, Slack, Discord, generic JSON)

## Security Model

**php-guard is a detection and friction layer, not a sandbox.** It intercepts a fixed list of internal functions and `eval()`, logs every call, and can block some of them. It is **not** a replacement for `disable_functions`, `open_basedir`, or a WAF.

Recommended posture:

1. Use **directory policies with `guard.mode=block_all`** for any path that does not legitimately need shell execution or `eval()` (uploads, user-writable directories, generated code). `block_all` is the only mode that is not bypassable by argument obfuscation.
2. Pair with `disable_functions` in the FPM pool or Apache config for functions that must never exist.
3. Treat `block_pattern` as a best-effort heuristic only. Regex rules on stringified arguments are trivially bypassable.
4. The default `guard.empty_rules_action=block` is already fail-closed — keep it for production `block_pattern` deployments.
5. Leave `guard.allow_runtime_reload=0`.
6. Treat rules files, whitelist, and `policy.d` as trusted computing base (not writable by the PHP worker).

Known uncovered execution sinks include `FFI` (when `ffi.enable=true`) and `include`/`require` of attacker-controlled files (visibility-only via `guard.include_hook`). `mail()` and `mb_send_mail()` are hooked (5th-parameter sendmail argument injection and the `putenv()`/`LD_PRELOAD` chain), and `imap_open()` is hooked too — its mailbox string is a known c-client RCE vector (CVE-2018-19518). See the full documentation for details.

## Rule grammar (rules.conf / whitelist.conf)

The same grammar applies to `guard.rules_file` and
`guard.whitelist_file`:

```
<function> <args-regex> [field=pattern ...] [action=log|block]
```

- `<function>` — hooked function name, or `*` (any function; wildcard
  rules are matched with a linear pass and do not disable the
  per-function index).
- `<args-regex>` — POSIX ERE against the stringified arguments; `*` or
  empty matches anything.  Quote patterns containing spaces.
- `field=pattern` — optional ANDed conditions: `header=<glob>` (whole
  serialized header blob), `header.<Name>=<glob>` (name
  case-insensitive), `user_agent=<glob>`, `file=<glob>`,
  `backtrace_file=<glob>`.  A value of exactly `*` is a no-op; inside a
  value `*` is a glob wildcard that also matches `/`.
- `action=log` — record the matched rule but never block (staged
  rollout); a matching blocking rule still wins regardless of order.

Examples:

```ini
exec        \b(rm|curl|wget)\b
*           \beval\b        header.referer=*  action=log
exec        .*              file=/var/www/cron/*     user_agent=*
```

`header.referer=*` in the second line is deliberately a no-op example of
the `*` value; whitelist entries keyed on `header=`/`user_agent=` are
warned about at load time (client-controlled, full bypass).

Test a rule offline before rolling it out (CLI only — the report shows
every matching entry and the verdict each mode would produce):

```bash
php -d extension=guard.so \
    -d guard.rules_file=/etc/php-guard/8.6/rules.conf \
    -d 'guard.test_rule=exec rm -rf ${IFS}/tmp' -r ''
```

(Quote the value with inner double quotes when it contains `|` or `&`:
`-d 'guard.test_rule="exec echo x|base64 -d|sh"'`.)

## Quick Start

### APT repository (recommended)

Official signed packages are available for Ubuntu 20.04 (`focal`), 22.04 (`jammy`), 24.04 (`noble`), and 26.04 (`resolute`).

> **Ubuntu 20.04 (focal) note.** No apt archive publishes recent PHP for
> focal anymore (the ondrej/sury archives stopped in June 2025, and
> GitHub's `ubuntu-20.04` runners plus `setup-php` support ended earlier
> that year), so the release pipeline builds **every** PHP version from
> the official php.net sources for the focal packages — see
> [`tools/build-php-source.sh`](tools/build-php-source.sh).  The packages
> install `guard.so` into `/usr/lib/php/<ABI>/` (the `ZEND_MODULE_API_NO`
> of that PHP), which is the same directory layout as the 22.04/24.04/26.04
> packages.  A focal package pairs with:
>
> - `php7.4-guard` — Ubuntu's own focal `php7.4` packages, or
> - `phpX.Y-guard` (8.0–8.7) — a PHP built with
>   `tools/build-php-source.sh X.Y` (php ≥ 8.1 must come from source on
>   focal; `phpX.Y-common` debs from a frozen archive also work, since the
>   extension directory layout matches).

```bash
sudo bash -c '
set -e
REPO_URL="https://wieslawgolec.github.io/php-guard-apt"
KEYRING="/usr/share/keyrings/php-guard.gpg"
LIST="/etc/apt/sources.list.d/php-guard.list"

. /etc/os-release
SUITE="${VERSION_CODENAME}"
ARCH="$(dpkg --print-architecture)"

mkdir -p /usr/share/keyrings
curl -fsSL "${REPO_URL}/KEY.gpg" | gpg --dearmor -o "${KEYRING}"
chmod 0644 "${KEYRING}"

echo "deb [signed-by=${KEYRING} arch=${ARCH}] ${REPO_URL} ${SUITE} main" > "${LIST}"

apt-get update
'

# Install the package matching your PHP version (example for 8.6)
sudo apt-get install php8.6-guard
```

The package is named `phpX.Y-guard` (e.g. `php8.6-guard`) and provides the virtual package `php-guard`.  
It installs `guard.so`, enables the extension via `phpenmod`, and places a default `rules.conf` under `/etc/php-guard/<version>/`.

See the full documentation for verification steps, directory policies, and configuration.  
The default `guard.mode=log` is safe to deploy. For production `block_pattern` the default `empty_rules_action=block` is already fail-closed.

### PECL / PIE (new)

The extension carries `package.xml` (PECL) and `composer.json` (PIE —
[PHP Installer for Extensions](https://github.com/php/pie)), so it can be
installed with either toolchain when it has been published:

```bash
# PECL
pecl install guard
# or with pickle
pickle install package.xml

# PIE (PHP 8.1+ toolchain; the extension itself still supports 7.0+)
composer require wieslawgolec/php-guard --binary
pie install wieslawgolec/php-guard
```

Both honour the same configure flags as a source build; PCRE2 rule
matching is auto-detected (`--force-guard-pcre2` style options can be
passed through the respective tool).

### Optional: webhook notifier as a systemd service (Ubuntu)

The notifier is **not installed by default** — plain `apt install php8.6-guard` places nothing notifier-related into `/etc` and enables no service. The package ships the raw material under `/usr/share/php-guard/8.6/` instead. To opt in:

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
```

This installs the notifier script and a sample configuration (`/etc/php-guard/8.6/notifier.env`, mode 0600, never overwritten on re-install) plus the systemd unit `/etc/systemd/system/php8.6-guard-notifier.service` — **disabled** — and prints the next-step commands. Then:

1. Put your webhook URL(s) into the configuration. WeCom (`WECOM_URL_*`), Slack (`SLACK_URL_*`), Discord (`DISCORD_URL_*`) and generic JSON (`WEBHOOK_URL_*`) destinations can be combined freely — an event goes to every configured destination of its channel; one `*_URL_BLOCK` of any provider is required.
2. Verify the configured URLs actually work — sends one test message per configured webhook:

   ```bash
   sudo python3 /etc/php-guard/8.6/guard-notifier.py --test
   ```

3. Enable and start the service:

   ```bash
   sudo systemctl enable --now php8.6-guard-notifier
   ```

Manage it with `systemctl start/stop/restart/status/disable php8.6-guard-notifier`. While the configuration is missing or still contains the sample placeholder, the service refuses to run (exit code 2, `RestartPreventExitStatus=2` in the unit) instead of restart-looping — `journalctl -u php8.6-guard-notifier` shows what to fix, and `sudo python3 /etc/php-guard/8.6/guard-notifier.py --check` validates the configuration offline. The notifier parses both the default text log and `guard.log_format=json`. See the documentation for details.

### Build from source (alternative)

1. **Build the extension** (a multi-version build script is provided):

```bash
chmod +x build.sh
./build.sh
```

or build for selected PHP versions only:

```bash
./build.sh 8.1 8.6
```

Rule matching uses libpcre2-8 (JIT) when the build host provides it —
the same library PHP 7.3+ already links on distro builds, so there is no
extra library footprint and matching is usually faster than glibc's
`regexec()`. On hosts without the header/library, or with
`--disable-guard-pcre2`, the extension transparently falls back to the
POSIX engine; `php -i` shows which one is active.

2. **Install the compiled** `.so` **file** into the PHP extension directory:

```bash
sudo cp build/php8.6/modules/guard.so "$(php-config8.6 --extension-dir)/"
```

3. **Enable the extension**:

```bash
echo "extension=guard.so" | sudo tee /etc/php/8.6/mods-available/guard.ini
sudo phpenmod -v 8.6 guard
```

4. **Configure** `guard.mode`, rules, and (optionally) directory policies as needed.  
   For full configuration examples and explanations, see the documentation linked above.

## Repository Contents

For installation, see the [APT guide](docs/APT-INSTALL.md). For a visual overview of the modes, see the [illustrated guide](docs/illustrated-guide.md). The [documentation](docs/) is available in English, Polish and Chinese.

Run these checks from the repository root.

| Task | Start here | How to check |
| --- | --- | --- |
| Change the extension or build configuration | [`guard.c`](guard.c), [`config.m4`](config.m4) | [`.github/workflows/test.yml`](.github/workflows/test.yml) |
| Check the build helpers | [`build.sh`](build.sh), [`Makefile`](Makefile) | `bash tests/build-helper.sh`, `bash tests/make-build.sh` |
| Check the PHP source builder (Ubuntu 20.04) | [`tools/build-php-source.sh`](tools/build-php-source.sh) | `bash tests/php-source-helper.sh` (offline, stubbed); a real build: `bash tools/build-php-source.sh 8.6` |
| Check PHP-FPM and Apache | [Docker smoke test](tests/sapi-smoke.sh) | `bash tests/sapi-smoke.sh 8.3` (optional, requires Docker) |
| Build an Ubuntu package | [Package script](tools/package.sh), [templates](packaging/) | On a PHP 8.3 build host, run `bash tools/package.sh --source 8.3`, then `bash tests/check-deb.sh pkg/*.deb 8.3` with exactly one DEB in `pkg/`. On Ubuntu 20.04, first build the PHP: `bash tools/build-php-source.sh 8.3`, then package as above. |
| Configure webhook notifications (WeCom, Slack, Discord, JSON) | [Notifier](guard-notifier.py), [sample settings](notifier.env.example) | `python3 guard-notifier.py --check` validates the configuration offline. |
| Test rules offline before a rollout | [`guard.test_rule`](docs/php-guard-documentation-en.md#configuration) | `php -d extension=guard.so -d guard.rules_file=rules.conf -d 'guard.test_rule=exec <args>' -r ''` |

## Development

- **Auto-formatting on commit.**  Run `make hooks` once per clone — it
  sets `git config core.hooksPath .githooks`, so every commit runs
  `.githooks/pre-commit`: the **changed lines** of staged `.c`/`.h`
  files are formatted with `clang-format` (style in
  [`.clang-format`](.clang-format)) and re-staged before the commit
  lands — untouched code is never reformatted.  The hook reads the
  **staged** content (unstaged edits are never pulled into the commit)
  and only rewrites the worktree file when it matched the staged
  content.  If `clang-format` is not installed the commit proceeds with
  a warning; set `GUARD_STRICT_FORMAT=1` to fail instead.
- **Build and test.**  `make` builds for every detected PHP version
  (`build.sh`); the CI matrix (`.github/workflows/test.yml`) runs the
  functional tests in `tests/` on PHP 7.0–8.7, NTS and ZTS.  The same
  suite runs a second time on Ubuntu 20.04 (`ubuntu:20.04` containers,
  with every PHP built from source by `tools/build-php-source.sh`,
  cached between runs) so the oldest supported release is covered with
  its own gcc 9.3 / glibc 2.31 toolchain.  The functional suite itself
  lives in `tests/functional-suite.sh` (with `tests/memory-check.sh` for
  the valgrind pass) — one script, used by every environment.
- **Rule engines.**  The CI matrix builds with PCRE2 (JIT) when
  available and the POSIX fallback otherwise — both engines run the
  same functional suite.

## Support the project

If this plugin saves you time, you can support development:

- **GitHub Sponsors:** [github.com/sponsors/wieslawgolec](https://github.com/sponsors/wieslawgolec)
- **Buy Me a Coffee:** [buymeacoffee.com/wieslawgolec](https://buymeacoffee.com/wieslawgolec)

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for the full text.
