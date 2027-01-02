# php-guard — PHP Security Guard Extension

**Version 0.0.4-alpha**
**Author:** Wieslaw Golec (wieslawgolec@crazysales.com.au)  
**Repository:** https://github.com/wieslawgolec/php-guard  
**APT repository:** https://github.com/wieslawgolec/php-guard-apt  
**License:** MIT

**php-guard** is a PHP extension that hooks a set of dangerous functions and `eval()`, logs every call, and can optionally block them according to configurable POSIX Extended Regular Expression rules.

It supports PHP 7.0 through 8.7 (including the current git master).

## Table of Contents

1. [Overview](#overview)
2. [Supported PHP Versions](#supported-php-versions)
3. [Features](#features)
4. [Installation](#installation)
5. [Configuration](#configuration)
6. [Directory Policies](#directory-policies)
7. [Rules and Whitelist Format](#rules-and-whitelist-format)
8. [Log Format](#log-format)
9. [WeCom Notifier](#wecom-notifier)
10. [Performance](#performance)
11. [Security Considerations](#security-considerations)
12. [Known Limitations](#known-limitations)
13. [Design Notes](#design-notes)

## Overview

php-guard intercepts the following internal functions:

- `exec`, `system`, `shell_exec`, `passthru`
- `proc_open`, `popen`, `pcntl_exec`
- `putenv`, `dl`, `assert`
- `mail`, `mb_send_mail` (5th-parameter sendmail argument injection; `mb_send_mail` is hooked lazily at the first request when mbstring is loaded after guard)
- `imap_open` (only when the `imap` extension is loaded; its mailbox argument reaches c-client, which may hand it to `rsh`/`ssh` — CVE-2018-19518. The hook is installed at startup when `imap` is already loaded and retried on every request otherwise, like `mb_send_mail`)
- `eval()` (via the `zend_compile_string` hook)

For every call it records a detailed log entry. Depending on the configured mode (and any matching directory policy) it can:

- **none** / **disabled** — extension is effectively off
- **log** — only record the call
- **block_all** — block every hooked function (unconditionally, before any regex)
- **block_pattern** — block only calls whose arguments match a rule (with optional whitelist override)

The module name is `guard`. The shared object is installed as `guard.so`. INI directives are prefixed with `guard.`. The userland function is `guard_reload()` (disabled by default).

## Supported PHP Versions

| Version range     | `zend_compile_string` signature                          | Notes                                      |
|-------------------|----------------------------------------------------------|--------------------------------------------|
| 7.0 – 7.4         | `(zval *, char *)`                                       | Full support, ZTS-aware                    |
| 8.0 – 8.1         | `(zend_string *, const char *)`                          | Full support                               |
| 8.2 – 8.7 (master)| `(zend_string *, const char *, zend_compile_position)`   | Identical signature; no code changes needed |

The extension is regularly tested against PHP 8.6 (GA) and 8.7 (git master). The CI matrix builds and runs the functional test suite on every version from 7.0 to 8.7 in **both** the NTS and the ZTS build (`phpts: ts` selects setup-php's thread-safe build; a post-build `PHP_ZTS` assertion makes sure every ZTS row really runs the threaded SAPI).

## Features

- Hooks the listed dangerous functions and `eval()`, including `mail()`/`mb_send_mail()` (their 5th parameter is the sendmail argument-injection vector and the receiver of the `putenv()`/`LD_PRELOAD` chain) and `imap_open()` (CVE-2018-19518; hooked whenever the `imap` extension is loaded).
- Three main operating modes plus an explicit `none`/`disabled` state.
- Directory policies via `policy.d/` (INI-style files that override mode and allow-log per path prefix; longest match wins).
- Extended rule / whitelist syntax with optional `field=pattern` conditions (`file`, `backtrace_file`, `header`, `header.<Name>`, `user_agent`), glob wildcards and quoted values; ANDed; classic two-token rules fully supported.
- Shell-normalized rule matching for the process functions (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`): rules are also evaluated against a normalized copy of the arguments (quotes stripped, `\x`/octal and `$'…'` ANSI-C escapes decoded, `${IFS}`/`$IFS` expanded to a space, unquoted newlines/tabs folded), with path globs expanded against the filesystem and encoded payloads decoded when the command chain contains a decoder — `base64`/`base32`/hex (`xxd -r`), nested layers, gzip/zlib blobs (zlib build), `rev`, and payloads inside `python -c` / `perl -e` / `php -r` one-liners.
- Bounded array rendering: array arguments render as `[elem1 elem2 …]` (strings/ints inlined, up to 8 elements, nesting depth 1) so `proc_open(['/bin/sh','-c',$cmd])` and `pcntl_exec` argv are visible to rules. String keys render as `key=value`, so env maps like `proc_open($cmd, $spec, $pipes, $cwd, ['LD_PRELOAD' => $path])` are visible to rules (previously the variable name lived in the key and was never matchable).
- Per-request log line cap (`guard.max_log_lines_per_request`, default 1000); after the cap, one `TRUNCATED` line is emitted and further lines are suppressed for that request.
- Log file size cap (`guard.max_log_size`, default 104857600 = 100 MiB); writes are skipped with a single warning until the file is rotated.
- Argument length cap (`guard.max_arg_length`, default 65536 = 64 KiB): bounds the string used for regex matching and logging; in blocking modes an oversize capture is blocked with the synthetic rule `(oversize_args)` (fail closed), and logged captures are truncated with an explicit ` ...[guard:TRUNCATED]` marker.
- CLI context in log lines (`[cli:user=…,script=…,parent=…]`) for the `cli`/`phpdbg` SAPIs when `guard.backtrace=1` or `guard.backtrace_log=1`.
- `guard_reload()` gated by `guard.allow_runtime_reload` (default `0`).
- Startup warnings when `ffi.enable=true` (`FFI::cdef()` bypasses the hooks), when the `imap` extension is loaded (`imap_open()` is hooked, but its mailbox argument is a known RCE vector — the warning asks for rules or a directory policy to cover it) and when `mailparse` is loaded (part of the `sendmail`/`LD_PRELOAD` surface); plus a notice that `block_pattern` is a best-effort denylist and a warning when `block_pattern` runs with `empty_rules_action=allow` and no usable rules (every hooked call would be allowed).
- `guard.empty_rules_action` (`allow` / `block` / `log`) controls behaviour when no usable rules are loaded (**default `block`** — fail-closed).
- Optional separate allow-log file.
- Automatic rules reload when the rules or whitelist file mtime changes (checked in RINIT, or at most once per `guard.reload_interval` seconds per worker when that opt-in throttle is set — then a clean request runs `RINIT` without any guard syscall).
- Hardened loading for rules, whitelist and policy files: `O_NOFOLLOW`, owner/group checked against `guard.policy_owner` / `guard.policy_group`, refusal of world-writable and non-regular files, 4 MiB size limit. The `guard.policy_dir` **directory itself** gets the same owner/group and world-writable checks (on a shared host a world-writable policy directory would allow files to be swapped while they are being loaded); a missing directory is a silent no-op.
- Directory policies understand the same `guard.mode` vocabulary as `php.ini` — `log`, `block_all`, `block_pattern`, `none` / `disabled`.
- Fast path for small rule sets; hash index when ≥ 200 rules. A `*` (any-function) rule no longer disables the index: wildcard rules are kept in a small side list that is walked after the hash lookup.
- Thread-safe rule access on ZTS builds (mutex-protected; the flags shared between threads are C11 atomics).
- Additional process-wide mutex for serializing log writes.
- Log-field escaping (`\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`, plus every other C0 control character and DEL as `\xNN`), so a crafted argument can neither forge a log line nor inject terminal escape sequences into `tail -f`/`less`/`journalctl`.
- `guard.log_request_vars=1`: BLOCK lines capture `$_GET`/`$_POST`/`$_COOKIE`; secret-looking keys are redacted **before** the value reaches the log — as a POSIX ERE shape of the value (`password=[a-z0-9]{7}`) that can be pasted straight into a whitelist rule.
- `guard.redact_putenv` (default on): `putenv()` arguments whose variable name looks secret are logged with the value replaced by the same ERE shape (`SECRET=[A-Za-z0-9]{6}`); rule matching always sees the raw argument.
- `guard.backtrace_log=1` (frame list on every logged line), log-only visibility hooks for `include`/`require` (`guard.include_hook=1`) and `error_log()` (`guard.error_log_hook=1`), ISO-8601 UTC millisecond timestamps, and a `request_id` that is unique across hosts and boots.
- `guard.log_channel=file|syslog|both`: BLOCK events can additionally (or exclusively) go to syslog; a one-shot warning is emitted when no syslog daemon is listening on `/dev/log`, so a misconfigured channel cannot silently drop events.
- Warning logged when a regex fails to compile (rule is ignored).
- Optional WeCom (WeChat Work) webhook notifier with deduplication, batching, rate-limit handling, source labelling (`src: …`), secret redaction (exfil guard) and webhook host allow-listing.
- Default rules path: `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- Default whitelist path: `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- Default policy directory: `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- Default log path: `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`

## Installation

### APT Repository (recommended)

Official Ubuntu packages are published to a signed APT repository hosted on GitHub Pages.

- **Repository URL:** https://wieslawgolec.github.io/php-guard-apt
- **Signing key:** https://wieslawgolec.github.io/php-guard-apt/KEY.gpg
- **Package name:** `phpX.Y-guard` (e.g. `php8.6-guard`) — provides the virtual package `php-guard`
- **Supported Ubuntu releases:** 20.04 (`focal`), 22.04 (`jammy`), 24.04 (`noble`), 26.04 (`resolute`)

> **Ubuntu 20.04 (focal):** nothing publishes recent PHP for focal anymore
> (the ondrej/sury apt archives stopped in June 2025), so the focal
> packages are built from the official php.net sources by
> `tools/build-php-source.sh` in the php-guard repository. The package
> still installs `guard.so` into the same `/usr/lib/php/<ABI>/`
> directory as on the other releases, so it pairs with Ubuntu's own
> focal `php7.4` or any PHP built from source — see
> [APT-INSTALL.md](APT-INSTALL.md) for the details.

Packages are generated by `tools/package.sh` (one binary package per PHP version). There is no `php-guard-common` metapackage — each package is self-contained.

#### Quick install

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
sudo apt-get install php8.6-guard
```

**What the package installs:**

- `guard.so` into the PHP extension directory
- `guard.ini` (`extension=guard.so`) into `/etc/php/<version>/mods-available/`
- Example `rules.conf` into `/etc/php-guard/<version>/rules.conf`
- Default `whitelist.conf` into `/etc/php-guard/<version>/whitelist.conf` (no active entries — fail-closed)
- A logrotate snippet into `/etc/logrotate.d/php<version>-guard` (daily, keep 14, compress; edit the `postrotate` hook if you run PHP-FPM)
- A fail2ban filter into `/etc/fail2ban/filter.d/php<version>-guard.conf` (per-version, like the logrotate snippet; enables banning hosts that produce BLOCK events — see "Syslog channel and fail2ban")
- The WeCom notifier material under `/usr/share/php-guard/<version>/` (`guard-notifier.py`, a templated `notifier.env.example`, the `php<version>-guard-webhook-notifier.service` unit and `install-notifier.sh`) — nothing notifier-related goes into `/etc` and no service is enabled until you run the installer; see [Installing as a systemd service](#installing-as-a-systemd-service-ubuntu-packages)
- postinst enables the module for all SAPIs via `phpenmod`
- prerm disables it via `phpdismod`

Every file the package ships under `/etc` (`guard.ini`, `rules.conf`, `whitelist.conf`, the logrotate snippet and the fail2ban filter) is registered as a dpkg **conffile**, so a package upgrade never silently replaces an edited configuration: unmodified files are updated in place, modified ones get dpkg's standard prompt (keep your version is the default), and non-interactive upgrades keep your file and save the new default as `<file>.dpkg-dist`. Details in the [APT guide](APT-INSTALL.md#configuration-files-survive-upgrades).

After installation, restart PHP-FPM. If you plan to use directory policies:

```bash
sudo mkdir -p /etc/php-guard/8.6/policy.d
sudo chown root:root /etc/php-guard/8.6/policy.d
sudo chmod 0755 /etc/php-guard/8.6/policy.d
```

Review the security model before relying on the extension for protection. The default `guard.mode=log` records calls without blocking anything. For directories that must not execute shell commands or `eval()` at all, add a drop-in policy with `guard.mode=block_all` and pair it with `disable_functions` in the FPM pool. `block_pattern` is a heuristic, not a control — see [Security Considerations](#security-considerations).

### Building from source

```bash
phpize
./configure --enable-guard
make -j"$(nproc)"
sudo make install
```

Or use `build.sh` for multi-version builds. Install `guard.so` and enable via `phpenmod`.

`./configure` verifies the platform requirements before the build starts:

- `pthread.h` and a working `pthread_mutex_lock` are **required** (the log-write lock is used on every build, not only under ZTS); `-lpthread` is added only when libc does not provide the symbol itself (glibc ≥ 2.34 does).
- `sys/random.h` / `sys/syscall.h` are probed: when the `getrandom(2)` path cannot be compiled, configure warns that `request_id` will use `/dev/urandom` instead of failing later.
- `zlib.h` / `libz` are auto-detected (`--enable-guard-zlib`): when present, the shell normalizer can inflate gzip/zlib payloads (`base64 -d | gunzip`); without them — or with `--disable-guard-zlib` — compressed payloads stay encoded and every other decoder works unchanged (`php -i` shows `Payload inflate`). Like PCRE2, this uses the shared libz PHP itself already links on distro builds.

#### Source layout

| File | Contents |
|------|----------|
| `guard.c` | module entry, INI table, function hooks, `guard_check_block()`, `request_id` |
| `guard_log.c` | field escaping, log-file and syslog writer, request-variable capture and secret redaction |
| `guard_policy.c` | hardened file opens, directory policies, INI parsing of policy files |
| `guard_rules.c` | rule grammar, loading, indexing and matching |
| `guard_internal.h` (+ one header per module) | shared types, globals and prototypes |

`config.m4`, `build.sh` and `tools/package.sh` build and ship all four sources.

#### Development workflow

Run `make hooks` once per clone: it points `git config core.hooksPath` at `.githooks`, so every commit runs `.githooks/pre-commit`, which formats the **changed lines** of the staged `.c`/`.h` files with `clang-format` (style in `.clang-format`) and re-stages them. Untouched code is never reformatted, the hook only reads staged content, and a missing `clang-format` produces a warning instead of a failed commit (set `GUARD_STRICT_FORMAT=1` to make it fail).

## Configuration

### php.ini (system)

```ini
extension=guard.so

guard.log_file=/var/log/php-8.6-guard.log
guard.rules_file=/etc/php-guard/8.6/rules.conf
guard.whitelist_file=/etc/php-guard/8.6/whitelist.conf
guard.allow_log_file=
guard.policy_dir=/etc/php-guard/8.6/policy.d
guard.policy_owner=root
guard.policy_group=root
guard.mode=log
guard.backtrace=0
guard.backtrace_log=0
guard.empty_rules_action=block
guard.allow_runtime_reload=0
guard.max_log_lines_per_request=1000
guard.max_log_size=104857600
guard.max_arg_length=65536
guard.include_hook=0
guard.error_log_hook=0
guard.log_request_vars=0
guard.redact_putenv=1
guard.log_channel=file
guard.log_format=text
guard.include_filter=
guard.test_rule=
guard.incoming_request_id_header=
guard.log_buffer=0
guard.log_buffer_size=65536
guard.reload_interval=0
```

All settings are `PHP_INI_SYSTEM` (including `guard.mode`). Directory-specific overrides are handled by policy files, not `.user.ini`.

Default values:

- `guard.log_file` → `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`
- `guard.rules_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- `guard.whitelist_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- `guard.policy_dir` → `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- `guard.policy_owner` / `guard.policy_group` → `root`
- `guard.mode` → `log`
- `guard.backtrace` → `0` (frame list on BLOCK lines)
- `guard.backtrace_log` → `0` (frame list on every logged line — the hunting mode for `mode=log` deployments)
- `guard.empty_rules_action` → `block`
- `guard.allow_runtime_reload` → `0` (disabled)
- `guard.max_log_lines_per_request` → `1000`
- `guard.max_log_size` → `104857600` (100 MiB)
- `guard.max_arg_length` → `65536` (64 KiB)
- `guard.include_hook` → `0` (off; `1` enables log-only include/require visibility)
- `guard.error_log_hook` → `0` (off; `1` enables log-only error_log() visibility)
- `guard.log_request_vars` → `0` (off; `1` captures `$_GET`/`$_POST`/`$_COOKIE` on BLOCK lines)
- `guard.redact_putenv` → `1` (on; `1` replaces the value of secret-looking `putenv()` arguments with its ERE shape in the log, `0` logs the values verbatim — matching always sees the raw argument)
- `guard.log_channel` → `file` (`file` / `syslog` / `both`)
- `guard.log_format` → `text` (the historic pipe/tab format; `json` writes one JSON object per line — see Log Format)
- `guard.include_filter` → empty (off; a comma-separated list of path prefixes — plus the special `://` entry for "any stream wrapper" — that narrows the `guard.include_hook` visibility hook to interesting includes only, e.g. `/tmp/,/dev/shm,php://,://`)
- `guard.test_rule` → empty (off; CLI/phpdbg only — the offline rule tester, see below)
- `guard.incoming_request_id_header` → empty (off; when set to an HTTP header name such as `X-Request-ID`, the header's value becomes the `request_id` of every guard log line of the request — proxy/APM correlation; falls back to the generated id when the header is missing or unsafe)
- `guard.log_buffer` → `0` (off; every line is written synchronously; `1` buffers LOG lines per request and writes them in one batch — see Log Format)
- `guard.log_buffer_size` → `65536` (64 KiB; the LOG buffer is flushed immediately when it exceeds this many bytes, `0` disables the cap)
- `guard.reload_interval` → `0` (the rules/whitelist `mtime` check and the directory-policy path resolution run on every request — the historic behaviour; `N` seconds runs each of them at most once per N seconds per worker, so a request that triggers no hooked function runs `RINIT` without a single guard syscall — see Performance)

`guard.empty_rules_action` controls what happens in `block_pattern` mode when no usable rules are loaded:

| Value   | Behaviour                                     | Recommended for                                    |
|---------|-----------------------------------------------|----------------------------------------------------|
| `allow` | Allow the call (legacy)                       | Compatibility only; not recommended for production |
| `block` | Block the call with rule `(no_rules)`         | **Default and recommended for production**        |
| `log`   | Log the call with rule `(no_rules)` and allow | Staged rollout — observe empty-ruleset frequency  |

The default is now **`block`** (fail-closed). This is the recommended setting for any production `block_pattern` deployment.

`guard.allow_runtime_reload` — if `1`, the userland `guard_reload()` function reloads rules and whitelist on demand. If `0` (default), `guard_reload()` emits a warning and returns `false` without touching the rules. Leave at `0` unless you have a concrete deployment reason to expose runtime reloads — the rules file is on the trusted-computing-base path.

`guard.max_log_lines_per_request` — bounds the number of guard log lines written per request. Once the cap is reached, one `TRUNCATED` line is emitted and further calls are silently not logged. `0` disables the cap. This bounds the damage from a single-request log flood (e.g. a loop calling `putenv()`).

`guard.max_log_size` — if the current log file size exceeds this many bytes, writes are skipped and a single warning is emitted until the file is rotated. `0` disables the cap. The extension does not rotate the file — see Log Rotation in Security Considerations.

`guard.max_arg_length` — hard cap (default 65536 = 64 KiB, `0` disables) on the stringified argument string that is regex-matched and logged per hooked call. Without it, a single `exec()`/`eval()` call with a multi-megabyte argument (bounded only by `post_max_size` / `memory_limit`) would be captured, escaped, regex-scanned whole and appended as one huge log line: memory/CPU amplification and a one-request disk-fill vector. When the cap is exceeded:

- the logged capture is truncated to the cap and ends with the explicit marker ` ...[guard:TRUNCATED]`, so operators can tell a truncated capture from a complete one;
- in blocking modes the call is blocked with the synthetic rule `(oversize_args)` — a capture beyond the cap cannot be evaluated reliably, so the call fails closed;
- in `log` mode nothing is blocked; only the truncated capture is logged.

`guard.log_request_vars` / `guard.redact_putenv` — secret redaction. Neither setting affects **matching**: rules and whitelist always evaluate the raw arguments. Redaction is applied only to the copy written to the log, and it replaces a secret value with a POSIX ERE fragment describing the value's shape, so a whitelist rule can be written straight from a BLOCK line instead of guessing the value:

| Observed value | Logged as |
|----------------|-----------|
| `hunter2` (lowercase alphanumerics) | `[a-z0-9]{7}` |
| `d41d8cd98f00b204e9800998ecf8427e` (lowercase hex — alphanumeric, so the generic class is used) | `[a-z0-9]{32}` |
| `3F2A9c7d41b8e6052d7a9ccb1f3e8a04` (mixed-case hex) | `[A-Za-z0-9]{32}` |
| `aBc-123_xyz` (base64url-style token) | `[A-Za-z0-9_-]{11}` |
| JWT (three dot-separated segments) | `[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+` |
| `P@ssw0rd!` (printable specials, up to 8 distinct) | `[A-Za-z0-9@!]{8}` |
| empty value | `(redacted:empty)` |

Captures longer than 4096 bytes use an open-ended interval (`{4096,}`) because the value may have been truncated by `guard.max_arg_length`. Values with whitespace or unprintable bytes fall back to `[^[:space:]]{N}` / `.{N}`. A key is treated as secret when its lower-cased name contains one of `password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `apikey`, `api_key`, `auth`, `authorization`, `credential`, `private`, `session`, `sessid`, `csrf`, `key`, `jwt`, `preload` (substring match on purpose — `monkey` is redacted too), or is 256 characters or longer. With `guard.redact_putenv=1` the same test is applied to the variable **name** of a `putenv("NAME=VALUE")` argument: `putenv("SECRET=abc123")` is logged as `SECRET=[A-Za-z0-9]{6}` while rules still see `SECRET=abc123`. Set `guard.redact_putenv=0` to log `putenv()` values verbatim.

`guard.log_format` — line format of the file channel. `text` (default) keeps the historic pipe/tab layout byte for byte. `json` writes one JSON object per line with the same fields, typed (`pid` and `line` are numbers; absent request fields are `null`) — made for log shippers (Filebeat/Vector/fluent-bit) and SIEM pipelines that prefer structured records over splitting on `" | "`. The syslog channel is unaffected. The shipped notifier daemon parses both formats.

`guard.include_filter` — opt-in fast prefilter for the `guard.include_hook` visibility hook. Framework applications include hundreds of files per request; with the filter set, every path that does not start with one of the configured prefixes — or, for the special `://` entry, does not contain a stream wrapper marker — skips the indicator scan, the include-rule evaluation and the log write entirely. Example:

```ini
guard.include_hook=1
guard.include_filter=/tmp/,/dev/shm,/proc/,php://,data://,://
```

Entries are path/wrapper prefixes (`/tmp/` matches `/tmp/staging/x.php`; `php://` matches `php://input`); the entry `://` matches any stream wrapper anywhere in the path. Empty (default) keeps the previous behaviour: every included path is checked. The filter only narrows what gets *logged* — it never blocks, and the exec-family hooks are unaffected.

`guard.test_rule` — the offline rule tester, CLI/phpdbg only. When set to `<function> <args>`, guard prints at request startup which loaded rules and whitelist entries match the sample call (raw and shell-normalized) and what each operating mode would do, then forces `guard.mode=none` for the remainder of the request:

```bash
php -d extension=guard.so \
     -d guard.rules_file=/etc/php-guard/8.6/rules.conf \
     -d 'guard.test_rule=exec rm -rf ${IFS}/tmp' -r '1;'
```

The `-r` payload must be non-empty (`1;` is a no-op statement): PHP 7.0–7.4 exit with status 254 when the `-r` code compiles to a NULL op-array, which an empty string always produces on those versions. `guard.test_rule_file` optionally supplies the file context that rules with a `file=` condition are matched against (the file the call would be made from). The friendlier front-end is `tools/test-rule.php` (see [Repository Contents](../README.md#repository-contents) in the README):

```bash
php tools/test-rule.php --func=exec --args="c'u'rl http://10.0.0.1/x" \
    --rules=examples/paranoid-read-only.rules.conf \
    --file=/var/www/html/index.php
```

Quote the value (`-d 'guard.test_rule="…"'`) when it contains `|` or `&` — PHP parses unquoted `-d` values as INI expressions. On a web SAPI the setting is refused with a startup warning and completely ignored, so a stray `php.ini` entry can never disable guard on a production pool.

`guard.incoming_request_id_header` — optional proxy/APM correlation. When set to an HTTP header name (e.g. `X-Request-ID`), guard looks the header up in `$_SERVER` (`HTTP_X_REQUEST_ID`) at the moment the first log line of the request is built and uses its value as the `request_id` of every line of the request — so a BLOCK event carries the exact correlation key the reverse proxy, CDN or APM already recorded, and `guard` rows join distributed traces without a lookup table. The value is used verbatim only when it is printable ASCII without whitespace or log-line separators (`|`, tabs, quotes, backslashes) and at most 128 bytes; anything else (missing header, empty, binary, overlong) falls back to the internally generated id. `PHP_INI_SYSTEM`, empty by default.

`guard.log_buffer` — request-scoped LOG line buffering (opt-in, default off; set `1` to enable). LOG lines are appended to a per-request buffer instead of being written one by one; the buffer is flushed (a) once at request shutdown, (b) before every synchronous line — `BLOCK`/`ALLOW`/`TRUNCATED` — so the file stays in chronological order, and (c) when the buffer exceeds `guard.log_buffer_size`. Requests that only LOG pay zero write syscalls while they run, and a long request's LOG rows land as one batch. BLOCK evidence is never buffered — a crash or `kill` cannot lose it. Off by default because the default mode is `log`: audit rows must reach the file the moment the event happens (visible to a `tail -f`) and survive a request that is killed without a shutdown (PHP-FPM's `request_terminate_timeout` sends SIGTERM), so `guard.log_buffer=0` keeps the historic write-per-line behaviour. The syslog channel (BLOCK events only) is unaffected.

`guard.log_buffer_size` — flush cap for the LOG buffer in bytes (default 65536 = 64 KiB): when the buffered bytes exceed this size the buffer is written out immediately. This bounds the memory a single request can pin in a LOG flood, on top of `guard.max_log_lines_per_request`. `0` disables the cap (flush only at request end / before a synchronous line).

## Directory Policies

Policies live in `guard.policy_dir` (default `/etc/php-guard/<version>/policy.d`). Each file is an INI-style document with:

```ini
path=/var/www/uploads
guard.mode=block_all
guard.allow_log_file=/var/log/php-guard-uploads.log
```

- Longest matching path prefix wins.
- Policies are loaded only at MINIT (changes require a PHP-FPM / Apache reload).
- Policy files are opened with `O_CLOEXEC` and `O_NOFOLLOW` (refuses to load if `O_NOFOLLOW` is unavailable on the platform).
- Ownership is checked against `guard.policy_owner` and `guard.policy_group` (default `root:root`) — for the policy files **and for the `guard.policy_dir` directory itself**, which is also refused when it is world-writable (otherwise files could be swapped between the directory listing and the open on a shared host). Unresolvable owner/group or a policy directory inside `DOCUMENT_ROOT` aborts policy loading; a missing directory is a silent no-op (no policies are loaded).
- `guard.mode` accepts the same vocabulary as the INI setting: `log`, `block_all`, `block_pattern` and `none` / `disabled`, so a policy can switch the guard off for one path — treat `policy.d` as part of the trusted computing base. An invalid `guard.mode` in a policy file emits a warning and the whole file is ignored (the path keeps the base mode); an invalid `guard.mode` in `php.ini` fails closed to `block_all`.
- `path` must be an absolute prefix (no trailing slash after canonicalization).

This is the recommended way to apply `block_all` to untrusted directories.

## Rules and Whitelist Format

Both the rules file and the whitelist file use the same format. Classic two-token rules remain fully valid and behave exactly as before.

### Classic format (still supported)

```
function    args_pattern
```

- Empty lines and lines starting with `#` are ignored.
- `args_pattern` is a POSIX Extended Regular Expression (`REG_EXTENDED | REG_NOSUB`).
- Pattern `*` (or an empty pattern) matches everything (wildcard for the argument).
- If `regcomp` fails the rule is ignored and a warning is emitted.

Example:

```
exec        (.*)(;|\||&&|\$\(|`)(.*)
system      (.*)(;|\||&&|\$\(|`)(.*)
eval        (base64_decode|eval|system|exec|passthru)
shell_exec  .*
```

### Extended format (field conditions)

Optional `field=pattern` conditions may appear after the first two tokens. All conditions on a line are **ANDed**.

Grammar:

```
function  args_pattern  [field=pattern ...] [action=log|block]
```

- First token: function name or `*` (any hooked function). Wildcard rules are kept in a small side list that is walked after the per-function hash lookup, so a single `*` rule no longer switches the whole ruleset back to linear scanning; the fail-safe order is preserved (a blocking rule still wins over a matching `action=log` rule).
- Second token: argument pattern (POSIX ERE), or `*` to skip the argument check.
- Remaining tokens: optional conditions and at most one `action=` token.
- `action=log` marks the rule as log-only: a match records the rule text in the guard log and **allows** the call — the staged-rollout path from `log` to `block_pattern` (promote one rule at a time). `action=block` is the default. A matching `action=log` rule never shadows a blocking rule: when any blocking rule matches the same call, the call is blocked regardless of rule order in the file (fail-safe). A malformed action value rejects the whole line.
- A value of exactly `*` is a no-op (the condition is ignored).
- A field that is not written is not checked.
- `*` inside a value is a glob wildcard (matches any sequence, including `/`).
- Values may be double- or single-quoted to preserve spaces and special characters.

Supported fields:

| Field              | Meaning                                              |
|--------------------|------------------------------------------------------|
| `file`             | File the call was made from (nearest user frame)     |
| `backtrace_file`   | File from the nearest backtrace frame               |
| `header`           | Whole serialized HTTP header blob                   |
| `header.<Name>`    | One specific header (name matched case-insensitively)|
| `user_agent`       | User-Agent convenience field                        |

Examples:

```
exec  (.*)  file=/var/www/upload/*
system *    backtrace_file=*/eval/*.php
exec  (.*)  header.User-Agent=*curl*  header.X-Requested-With=XMLHttpRequest
exec  *     header=*internal-proxy*
exec  "(.*)(&& |\|\| |;)(.*)"  header.User-Agent="*Mozilla*Windows*"
imap_open  \{.*rsh=
imap_open  \{
```

The last two lines cover `imap_open()` (only effective when the `imap` extension is loaded): the mailbox argument is stringified first, so `imap_open  \{.*rsh=` blocks a mailbox that makes c-client spawn `rsh`/`ssh` (the CVE-2018-19518 vector) and `imap_open  \{` blocks every mailbox. The same lines in `whitelist.conf` allow the matching mailboxes in `block_all` directories.

Matching semantics (for both rules and whitelist):

1. Match the function name unless it is `*`.
2. Match the argument regex unless it is `*`.
3. For each written condition: if the pattern is exactly `*` ignore it; if the required field is missing the rule does not match; otherwise perform a glob match (`fnmatch` without `FNM_PATHNAME`).
4. Whitelist still takes precedence over block rules.

Unknown field names are a load-time parse error (so a typo cannot silently disable a constraint). Existing two-token rules load unchanged.

Additional load-time validation and warnings:

- A line with more than 32 tokens is rejected with a warning at load time.
- Unterminated quotes or over-long tokens ignore the whole line with a warning.
- A stray token after the conditions (e.g. an unquoted pattern containing spaces) rejects the line — quote the pattern instead.
- A known field name written where the argument pattern belongs (e.g. `exec user_agent=*`) is rejected with a hint (did you mean `exec * user_agent=*`?).
- **Whitelist entries keyed on client-controlled `header.*` / `user_agent` conditions emit a warning at load time**: any request can spoof those headers, so such a whitelist is a full bypass by construction.

`header.<Name>` conditions are case-insensitive; names are normalized to lowercase with `_` converted to `-` (so `header.X-Requested-With` matches the `HTTP_X_REQUESTED_WITH` server variable). Glob metacharacters in a header *name* are rejected (they can never match).

Whitelist entries override blacklist matches for the same function (and now also for the same file/header conditions when present).

### How arguments are stringified and matched

Rules match against the **stringified** arguments of the hooked call:

| Argument type | Representation          |
|---------------|-------------------------|
| string        | Its bytes               |
| int           | Decimal digits          |
| float         | Decimal (via `serialize_precision`) |
| bool          | `true` / `false`        |
| null          | `null`                  |
| array         | Bounded summary: `[elem1 elem2 …]` — strings/ints inlined, up to 8 elements, nesting depth 1; string keys render as `key=value` (env maps of `proc_open`/`pcntl_exec`); deeper or empty arrays render as `<array>` |
| object        | `<object>`              |
| reference     | `<reference>`           |

This bounded rendering makes `proc_open(['/bin/sh','-c',$cmd])` and `pcntl_exec($path, $argv)` visible to rules — the array elements are part of the matched string.

**Shell-normalized pass.** For the process-execution functions (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) the rules are evaluated twice: once against the raw stringified arguments, and once against a *shell-normalized* copy:

- single and double quotes are stripped (`c'a't /etc/passwd` → `cat /etc/passwd`);
- `\x` hex, octal and `$'…'` ANSI-C escape sequences are decoded (`$'ca\x74'` → `cat`);
- `${IFS}` and bare `$IFS` are expanded to a space (`cat${IFS}/etc/passwd` → `cat /etc/passwd`);
- unquoted newlines, carriage returns and tabs are folded to spaces;
- **wildcard globs in absolute path words are expanded against the filesystem** the way the executing shell would (`/b?n/c?t` → `/bin/cat`), so a rule on the real binary catches the obfuscated invocation; multiple matches expand to the space-joined list in lexical order (shells sort pathname expansion; byte order is used here so the result is deterministic across filesystems and locales), and words whose globs have no match (or exceed the bounded scan) keep their literal form;
- **encoded payloads are decoded when the command chain contains a decoder**, and the decoded, printable text is appended to the normalized copy, so rules match what the shell will actually execute rather than the ciphertext. The decode pass recognizes the common loader shapes and keeps unwrapping nested layers (up to three deep):
  - pipe decoders — `base64 -d` (also `openssl enc -d -base64` / `openssl base64 -d`), `base32 -d`, `xxd -r -p` (hex): every token-shaped word of the command is decoded (`echo <b64>|base64 -d|sh`, `echo <hex>|xxd -r -p|sh`); a token whose decoded form is itself a token is decoded again, so `echo <b64 of b64>|base64 -d|base64 -d|sh` yields the innermost payload;
  - compression — a decoded blob that is not printable text but a gzip/zlib stream (the `base64 -d | gunzip` / `zcat` loader) is inflated, up to 8 KiB per blob, when the build found zlib (`--enable-guard-zlib`, auto-detected; `php -i` shows `Payload inflate => zlib …`). Without zlib the compressed blob stays encoded; bzip2/xz/zstd/lz4 streams cannot be followed on any build;
  - `rev` — the reversed normalized command is offered as an extra match candidate, because that is the text the next pipe stage receives (`echo '<reversed>'|rev|sh`);
  - interpreters handed inline code — `python -c`, `perl -e`/`-E`, `php -r`/`-R`, `ruby -e`, `node -e`: the payload is a string literal *inside* the code (`php -r 'eval(base64_decode("…"));'`, `python3 -c "import base64;exec(base64.b64decode('…'))"`), so the raw arguments are scanned for embedded base64/base64url (16+ characters) and hex runs and each is decoded.

  The pass never executes anything and is bounded in every dimension (at most 4 tokens and 8 embedded runs per text, nesting depth 3, 8 KiB inflate output per blob, 32 KiB of appended payload per call). It only ever *adds* match candidates — the raw-argument pass still runs first — and a command without one of these decoders is normalized exactly as before (a base64-shaped word without `base64 -d` is left alone).

Both additions only ever *add* match candidates for the rule engine (fail-safe: more blocking, never less) and run inside the existing single normalization pass — a few microseconds on the cold path of a process-execution call that is already paying `fork`/`execve`.

If either the raw or the normalized form matches a rule, the call is blocked. This closes the classic quoting and `${IFS}` evasions for these functions — but it is still a best-effort heuristic, not a guarantee (see Security Considerations).

The whole stringified argument string (raw and normalized) is bounded by `guard.max_arg_length`.

**Rule matching engine.** Rules compile with PCRE2 (JIT) when the build host has libpcre2-8 — the same library PHP 7.3+ already loads on distro builds, so the JIT matcher usually beats glibc's `regexec()` with no additional library pages. `--disable-guard-pcre2` (or a build host without the header/library) compiles the untouched POSIX ERE path instead; the rule grammar and semantics are identical either way, and `php -i` shows the active engine.

## Log Format

```
[2026-12-24T15:00:00.123Z] | 12345 | 12345-1703250000123456 | 192.168.1.100 | example.com | /index.php | GET | Mozilla/5.0 | exec | ls \| grep foo | /var/www/app.php:42 | BLOCK\t(.*) (;|\||&&|\$\(|`)(.*)\t@index.php:12 >> handle@/var/www/app.php:38 >> exec@/var/www/app.php:42\tGET[cmd=shell_exec] POST[password=[a-z0-9]{7}]
```

12 pipe-separated fields; the last field contains tab-separated values: `action`, `rule`, `backtrace`, then (only on BLOCK lines with `guard.log_request_vars=1`) the request-variable capture, and finally the referer (`HTTP_REFERER`, `-`/empty when absent).  The trailing tab fields are appended, never inserted, so the pipe-field count — and every parser written against it — is unchanged; older log lines simply have fewer trailing fields.

In `mode=log` the `rule` field is classified as well: the whitelist and the rules are evaluated for every logged call (nothing is ever blocked), so `rule` records why the call passed — `(whitelist)`, the matched rule pattern (including rules that would block in `block_pattern` mode), or empty when neither the whitelist nor any rule matched.  The WeCom notifier's `LOG_HIT_FILTER` builds on this.

Timestamps are ISO-8601 UTC with millisecond precision (`2026-12-24T15:00:00.123Z`), so guard lines correlate unambiguously with access logs, journald and the notifier, and bursts inside one second remain orderable.

### Buffered LOG writes (guard.log_buffer)

With `guard.log_buffer=1` (opt-in — the default is `0`, every line is written as it happens), LOG lines are **buffered per request** and reach the file in one batch — at request end, when the buffer exceeds `guard.log_buffer_size`, or right before the next synchronous line. `BLOCK`, `ALLOW` and `TRUNCATED` lines are always written synchronously, the moment they are produced, and a flush happens before them so the file stays in chronological order. Operators tailing the log should expect the LOG rows of a long request to appear when the request finishes; fail2ban is unaffected (it matches only `| BLOCK |` lines, which are synchronous) and the notifier tails asynchronously anyway. The request_id, IP/host/URI context and timestamps inside each line are unchanged — only the moment of the `write` moves. The C-side stream revalidation (dev/inode check at most once per second) happens at flush time, so a rotation that occurs during a long request is picked up the same way.

**`pcntl_fork()` and the buffer.** A child created by `pcntl_fork()` in the middle of a request inherits a copy of its parent's memory — including the buffered LOG lines. The extension hooks `pcntl_fork()` for exactly one purpose: in the child (the call returned `0`) the inherited buffer is dropped immediately, so the lines logged before the fork are written once, by the parent, at the parent's shutdown. Both processes then buffer and flush their own post-fork lines normally (each carrying its own `pid`). The hook is transparent for the policy — no rule evaluation, no log line, `pcntl_fork()` is not a blockable sink — and the forked child keeps the parent's `request_id`, since it continues the same request. Without `guard.log_buffer=1` there is nothing to reset and the hook is a plain pass-through.

Why it is off by default: the default mode is `log`, and an audit row is worth most at the moment it is produced — visible to an operator tailing the file, and still on disk when a request dies without a shutdown (a crash, a `kill -9`, or the SIGTERM PHP-FPM sends a worker at `request_terminate_timeout`). Buffered LOG rows of such a request are lost. Turn it on for LOG floods, where trading that for one `fwrite` per request is the right call; `BLOCK` evidence never depends on it.

### Request-variable capture (BLOCK lines)

With `guard.log_request_vars=1`, BLOCK lines carry a final field with a bounded rendering of the request superglobals — the place the exploit payload usually lives (`?cmd=`, the POST body of a webshell request):

- Format: `GET[k=v, ...] POST[...] COOKIE[...]`; up to 16 pairs per group.
- The whole field is bounded by `guard.max_arg_length` and carries the ` ...[guard:TRUNCATED]` marker when cut.
- Secret-looking keys (`password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `apikey`/`api_key`, `auth`, `authorization`, `credential`, `private`, `session`, `sessid`, `csrf`, `key`, `jwt`, `preload`, plus keys too long to inspect) never reach the log as plain text: their values are replaced by a **POSIX ERE shape** of the value (`POST[password=[a-z0-9]{7}]`, `token=[A-Za-z0-9]{32}`, a three-segment shape for JWTs — see the table under [Configuration](#configuration)), so a whitelist rule can be pasted straight from the BLOCK line. The shape never contains backslashes, spaces or commas, so it cannot break the `, `-separated field format.
- Values are escaped like every other field; non-scalar values render as `<value>`. A value containing an embedded NUL byte is logged in full up to the cap (the escaper receives the exact length, so nothing after the NUL is lost).
- `putenv()` calls are redacted the same way: when the variable name looks secret, the logged argument is `NAME=<ERE shape>` (`SECRET=[A-Za-z0-9]{6}`) while rule matching still sees the raw value. Controlled by `guard.redact_putenv` (default `1`).

Special characters in arguments and rules are escaped before logging (`\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`); every other C0 control character and DEL is written as `\xNN` (ESC becomes `\x1b`).

Special values in the last field:

- `action` is one of `BLOCK`, `LOG`, `ALLOW`, `NONE`, or the synthetic `TRUNCATED` (per-request log line cap reached).
- `rule` can be a synthetic value: `(no_rules)` (empty ruleset in `block_pattern` mode) or `(oversize_args)` (argument capture exceeded `guard.max_arg_length` and the call failed closed).
- An argument capture truncated by `guard.max_arg_length` ends with the literal marker ` ...[guard:TRUNCATED]`.

### JSON log lines (guard.log_format=json)

`guard.log_format=json` writes the same information as one JSON object per line, for log shippers and SIEM pipelines that prefer structured records:

```json
{"ts":"2026-12-24T15:00:00.123Z","pid":12345,"request_id":"…","ip":"192.168.1.100","host":"example.com","uri":"/index.php","method":"GET","user_agent":"Mozilla/5.0","func":"exec","args":"ls | grep foo","file":"/var/www/app.php","line":42,"action":"BLOCK","rule":"\\b(rm|curl)\\b","backtrace":"…","request_vars":null,"referer":null}
```

- Every line carries the **same key set**: `ts`, `pid`, `request_id`, `ip`, `host`, `uri`, `method`, `user_agent`, `func`, `args`, `file`, `line`, `action`, `rule`, `backtrace`, `request_vars`, `referer`.
- `pid` and `line` are JSON numbers; request fields absent for the SAPI (CLI runs, missing headers) are `null` instead of `-`; `backtrace`/`request_vars` are `null` when nothing was captured and `""` mirrors the text format's empty rule field.
- Field values are the **raw** values with JSON string escaping (`"`, `\`, controls as `\n`/`\u00XX`); bytes ≥ 0x80 pass through untouched.
- The line is built in the same single buffer the text format consumes, so the per-event cost is the same; the syslog channel is unaffected; the shipped notifier daemon parses both formats.

### CLI context

When `guard.backtrace=1` or `guard.backtrace_log=1` and the SAPI is `cli` or `phpdbg`, the backtrace field of **every** entry (including LOG/ALLOW, which normally carry no frame list) is annotated with:

```
[cli:user=root(sudo:alice),script=/var/www/cron/job.php,parent=cron]
```

- `user` — effective Unix user of the PHP process; when launched via `sudo`, the invoking human is noted as `root(sudo:alice)`; unresolvable users fall back to `uid:<number>`.
- `script` — entry-point script (what the CLI SAPI is executing; falls back to `$_SERVER['SCRIPT_FILENAME']`, then `argv[0]`).
- `parent` — parent process name from `/proc/<ppid>/comm` (Linux only; distinguishes `cron`, `bash`, `sudo`, `supervisord`, …).

This makes console/cron-originated events attributable even though `REMOTE_ADDR` / `HTTP_HOST` are `-` for CLI runs.

### Syslog channel and fail2ban

`guard.log_channel=syslog|both` additionally (or exclusively) writes **BLOCK events** to syslog via `openlog("php-guard", LOG_PID, LOG_AUTH)` — one bounded line per event (`func`, `rule`, `ip`, `uri`, `request_id`, a truncated `args` excerpt). These land in journald / `auth.log`, where `journalctl` and existing monitoring see them without tailing the guard log. `guard.log_file` is untouched in `syslog` mode (no file writes at all); `both` keeps the file.

The package ships a ready fail2ban filter, installed **once per PHP version** like the logrotate snippet (`packaging/fail2ban-filter.conf` → `/etc/fail2ban/filter.d/php<version>-guard.conf`; co-installed `phpX.Y-guard` packages never conflict, and each jail tails its own version's log):

```ini
# jail.local — example for PHP 8.4
[php8.4-guard]
enabled  = true
filter   = php8.4-guard
logpath  = /var/log/php8.4-guard.log
maxretry = 2
findtime = 600
bantime  = 3600
```

fail2ban itself is not a package dependency: the filter only becomes active when you enable a jail. `tests/check-deb.sh` asserts the per-version filter file is present and version-substituted in the built `.deb`.

The filter matches `| BLOCK |` lines with the client IP in the `REMOTE_ADDR` field (`<HOST>`). Guard's field escaping (a literal `|` inside any field becomes `\|`) guarantees the unescaped ` | BLOCK\t` separator can only come from the log writer, so a crafted argument cannot forge a BLOCK line. CLI runs log `-` in that field and never match.

**No silent drops.** `openlog()` and `syslog()` never report failures, so a missing syslog daemon would quietly discard every BLOCK event in `syslog`/`both` mode. The first syslog emit therefore probes `/dev/log` once and, when nothing is listening, emits a one-shot `E_WARNING` ("no syslog daemon is listening on /dev/log; syslog events will be dropped") to the PHP error log. The warning is one-shot: a daemon started later still receives the events (glibc retries the connection).

## WeCom Notifier

See `guard-notifier.py` and `notifier.env.example`. The notifier is a separate process that tails the guard log and forwards events to webhooks — do not merge it into the PHP request path.

**Providers.** Four webhook providers are built in, selected purely by which variables you set: WeCom (WeChat Work) markdown webhooks, Slack incoming webhooks (`{"text": …}`), Discord webhooks (`{"content": …}`) and a generic JSON webhook (`{"text": …}`) for anything that accepts a JSON body (Mattermost, Rocket.Chat, self-built collectors). An event goes to **every** configured destination of its channel, and one BLOCK URL of any provider is required. Existing WeCom-only configurations keep working unchanged. Adding providers adds zero overhead to the PHP request — the notifier tails the log asynchronously.

Both guard log formats are understood: the classic text format and `guard.log_format=json` lines.

Configuration (environment variables, see `notifier.env.example`):

| Variable | Default | Meaning |
|----------|---------|---------|
| `WECOM_URL_BLOCK` | — (see note) | WeCom webhook for BLOCK events; at least one `*_URL_BLOCK` of any provider is required |
| `WECOM_URL_ALLOW` | empty | WeCom webhook for ALLOW events |
| `WECOM_URL_LOG` | empty | WeCom webhook for LOG events |
| `SLACK_URL_BLOCK/ALLOW/LOG` | empty | Slack destinations for the three channels |
| `DISCORD_URL_BLOCK/ALLOW/LOG` | empty | Discord destinations for the three channels |
| `WEBHOOK_URL_BLOCK/ALLOW/LOG` | empty | Generic JSON webhook destinations for the three channels |
| `PHPGUARD_LOG` | `/var/log/php<version>-guard.log` | Guard log(s) to tail: a single path, a comma-separated list of paths, and/or shell wildcards — e.g. `/var/log/php8.6-guard.log,/home/*/guard-cli.log`. This covers CLI PHP runs by normal users, whose guard log is not the global file the FPM pool writes to. Literal paths are followed even before they exist (`tail -F` waits); wildcard entries are re-scanned every 30 s, so log files created after startup are picked up automatically. The shipped sample config is templated with the package's PHP version |
| `MIN_ACTION` | `BLOCK` | Minimum action level to forward (`LOG` < `ALLOW` < `BLOCK`) |
| `ALLOW_FUNC_FILTER` | empty | Comma list: only these functions produce ALLOW notices |
| `LOG_FUNC_FILTER` | empty | Comma list: only these functions produce LOG notices (counterpart of `ALLOW_FUNC_FILTER`).  Entries the extension does not hook are ignored, and zero valid entries means "all functions" — the filter can narrow the channel but never silence it.  Names accepted by the notifier: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`, `mb_send_mail`, `error_log`, `eval`, `include` |
| `BLOCK_FUNC_FILTER` | empty | Same rules as `LOG_FUNC_FILTER`, for BLOCK notices |
| `LOG_HIT_FILTER` | empty | Comma list of hit types for LOG notices: `whitelist` (matched whitelist.conf), `blacklist` (matched a rules.conf rule or a blocking policy such as `(block_all)`/`(no_rules)`), `none` (no rule involved).  Invalid entries are ignored; empty or fully invalid = all hits |
| `DEDUP_WINDOW` / `BATCH_WINDOW` / `BATCH_MAX` | `300` / `15` / `30` | Dedup window (s), batch window (s), max events per batch |
| `RATE_LIMIT_PER_MIN` | `18` | Max messages per minute; WeCom errcode `45009` and Slack/Discord HTTP `429` additionally sleep (capped at 60 s) |
| `MAX_CONTENT` | `3800` | Max message size (bytes); Slack/Discord messages are further capped by their APIs (3000 / 2000 bytes) |
| `NOTIFIER_SOURCE_LABEL` | empty | Hardcoded `src: …` origin label; when empty it is resolved automatically (hostname → FQDN → `HTTP_HOST` → `REMOTE_ADDR`) |
| `NOTIFIER_LANG` | `en` | Message language for the notifier's own output (`--check`/`--test`, error messages) and the static labels inside WeCom notices: `en` (default), `zh` (中文), `pl` (polski). Overridden by the `--lang` CLI flag. Event data (function names, URLs, rules, actions) is never translated |
| `NOTIFIER_EXFIL_GUARD` | `1` | Exfil guard on: redact secret-looking values (`password=`, `token=`, `api_key=`, … → `***`) and strip URI query strings. Values the extension already redacted to an ERE shape (`password=[a-z0-9]{7}`) are forwarded as they are — re-masking them would destroy the rule-authoring hint |
| `NOTIFIER_INCLUDE_ARGS` | `0` | Include `args:` in notices (omitted while the exfil guard is on) |
| `NOTIFIER_INCLUDE_BACKTRACE` | `0` | Include `bt:` in notices |
| `NOTIFIER_INCLUDE_URI_QUERY` | `0` | Include the URI query string (redacted) |
| `NOTIFIER_ARG_MAX` / `NOTIFIER_BT_MAX` | `80` / `160` | Max length of the args/backtrace fields in notices |
| `NOTIFIER_ALLOWED_WEBHOOK_HOSTS` | `qyapi.weixin.qq.com,hooks.slack.com,discord.com,discordapp.com` | Webhook host allowlist (exhaustive when set; add your own hosts for generic JSON webhooks) |

Hardening built into the notifier:

- **Webhook URL validation at startup** — every configured webhook must be `https://`, carry no credentials, and its host must be in `NOTIFIER_ALLOWED_WEBHOOK_HOSTS`.
- **Source labelling** — each notice is prefixed with `src: <label>` so multi-server aggregations are distinguishable.
- **Versioned notices** — every notice header, `--check`, `--test` and the daemon's startup line report the php-guard version the notifier ships with.  The version is templated from `guard.c`'s `GUARD_VERSION` at package build time, so the notifier and the extension always carry the same string (a copy run from a checkout reports `(dev)`).
- **Exfil guard** — notices sent to an external webhook are minimized by default: args and backtraces are omitted, the URI query string is stripped, and secret-looking values are redacted.
- **Markdown escaping** — every field interpolated into the WeCom markdown message is escaped, so a crafted `User-Agent`/`REMOTE_ADDR` cannot inject markdown into the admin's WeCom client.
- **Backpressure** — a full internal queue drops events with a rate-limited warning instead of blocking or growing unbounded.

### Installing as a systemd service (Ubuntu packages)

The notifier is **not part of the deb package by default**. Plain
`apt install php8.6-guard` places nothing notifier-related into `/etc`, and no
service is enabled or started. The package ships the raw material under
`/usr/share/php-guard/<version>/`:

| File | Purpose |
|------|---------|
| `guard-notifier.py` | the notifier script (installed into `/etc/php-guard/<version>/` on opt-in) |
| `notifier.env.example` | sample configuration (installed as `notifier.env` on opt-in; `@PHP_VER@` placeholders are substituted at package build time) |
| `php<version>-guard-webhook-notifier.service` | the systemd unit, rendered for this PHP version |
| `install-notifier.sh` | the installer/remover |

To install the notifier **after** the package is installed (example for PHP 8.6):

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
```

On success it installs:

- `/etc/php-guard/8.6/guard-notifier.py` — the notifier script (mode 0755);
- `/etc/php-guard/8.6/notifier.env` — the configuration, copied from the sample on first install only (mode 0600 — it holds your webhook keys; re-running the installer never overwrites it);
- `/etc/systemd/system/php8.6-guard-webhook-notifier.service` — the unit (`/etc/systemd/system` because it is a locally administered unit, unlike `php8.6-fpm.service` which lives in `/usr/lib/systemd/system`) — **installed disabled**; nothing is enabled or started automatically.

The installer then prints the information and the commands for the next steps: edit the configuration, send a test message, and `systemctl enable --now php8.6-guard-webhook-notifier`.

The unit content:

```ini
[Unit]
Description=php8.6-guard Webhook Notifier
Documentation=https://github.com/wieslawgolec/php-guard#readme
After=network.target

[Service]
Type=simple
EnvironmentFile=-/etc/php-guard/8.6/notifier.env
ExecStart=/usr/bin/python3 /etc/php-guard/8.6/guard-notifier.py
ExecReload=/bin/kill -USR1 $MAINPID
Restart=always
RestartSec=5
RestartPreventExitStatus=2
User=root
Group=root

[Install]
WantedBy=multi-user.target
```

#### Test mode and configuration check

The notifier script itself has two operator-facing modes (plus the default daemon mode):

| Mode | What it does | Exit codes |
|------|--------------|------------|
| `guard-notifier.py` (no arguments) | run the daemon (what the systemd service runs) | `2` on any configuration error |
| `--test` | send one test message to **every configured webhook URL** (`WECOM_URL_BLOCK`, plus `WECOM_URL_ALLOW`/`WECOM_URL_LOG` when set) and report per-URL `errcode` — verifies the configured URLs work before you enable the service | `0` when all sends answered `errcode=0`; `1` when the configuration is invalid (nothing is sent) or any send failed |
| `--check` | validate the configuration and print a report — no network, nothing sent | `0` when configured; `1` when not configured / invalid |
| `--env-file FILE` | load the configuration from `FILE` instead of `notifier.env` next to the script | — |
| `--lang LANG` | message language for output and notice labels: `en` / `zh` / `pl` (overrides `NOTIFIER_LANG`) | — |

```bash
sudo python3 /etc/php-guard/8.6/guard-notifier.py --check   # offline config validation
sudo python3 /etc/php-guard/8.6/guard-notifier.py --test    # one test message per configured webhook
```

A webhook URL still containing the sample placeholder (`…key=YOUR_…_KEY`) counts as **not configured**.

#### No restart loop on an unconfigured service

The service checks its configuration before doing anything: a missing, empty or still-placeholder `WECOM_URL_BLOCK`, or any invalid webhook URL (non-`https`, credentials, host outside `NOTIFIER_ALLOWED_WEBHOOK_HOSTS`), makes the notifier print the problem to stderr (→ the journal) and exit with code **2**. The unit sets `RestartPreventExitStatus=2`, which stops `Restart=always` for that exit code — so starting the service before it is configured reports the problem once and stays stopped instead of restart-looping every 5 seconds:

```bash
sudo systemctl start php8.6-guard-webhook-notifier
journalctl -u php8.6-guard-webhook-notifier     # shows exactly what to fix
```

Once the configuration is fixed (`--check` passes, `--test` succeeds), `systemctl start` (or `enable --now`) runs the daemon normally. Any other exit (crash, `SIGKILL`, …) still restarts after `RestartSec=5` as before.

#### Managing the service

```bash
sudo systemctl start    php8.6-guard-webhook-notifier
sudo systemctl stop     php8.6-guard-webhook-notifier
sudo systemctl restart  php8.6-guard-webhook-notifier
sudo systemctl status   php8.6-guard-webhook-notifier
sudo systemctl enable   php8.6-guard-webhook-notifier    # start at boot
sudo systemctl disable  php8.6-guard-webhook-notifier    # do not start at boot
```

#### Upgrades and removal

- **Package upgrade** — the `php<version>-guard` postinst refreshes an already-installed notifier: the script and the unit are updated to the new package version, the operator's `notifier.env` is never touched, and a running service is restarted once (`try-restart`) to pick up the new script. A fresh package install without a previously installed notifier only prints a hint pointing at `install-notifier.sh`.
- **Removing the package** — `apt remove php8.6-guard` does not remove an installed notifier (the script, config and unit are not dpkg-tracked files); the service keeps running harmlessly (no new guard lines are written once the extension is gone). Clean it up with:

  ```bash
  sudo /usr/share/php-guard/8.6/install-notifier.sh remove
  ```

  which stops/disables and deletes the unit and the script but **keeps** `notifier.env` (your webhook keys) — delete that file manually if you no longer need it.

## Log-only visibility hooks (include/require, error_log)

Two opt-in hooks extend the audit trail to the remaining RCE entry paths without taking any blocking decision:

- **`guard.include_hook=1`** — hooks `zend_compile_file`, the compile step of every `include`/`require`. Each included path is checked against (a) a built-in indicator set (`"://"` — catches `php://input`, `php://filter`, `data://`, `phar://`, `zip://`, remote URLs — `/tmp/`, `/dev/shm`, `/proc/`) and (b) any loaded rules whose function name is `include`. A hit is recorded as a `LOG` line with the function name `include`, the path as the argument, and the matched rule or `(include_indicator:…)`. This shows **which attacker-controlled file was executed** — the usual webshell entry path — complementing the exec-family hooks that show what the shell then *did*.
- **`guard.error_log_hook=1`** — hooks `error_log()` (log-only; `error_log(..., 1, ...)` is the remaining `putenv()`/`LD_PRELOAD` chain receiver). Every call is recorded as a `LOG` line.

Both are OFF by default and never block, regardless of `guard.mode` (except `none`, which disables them too). Cost when enabled: a few `strstr` calls plus one rule evaluation per include (~1–5 µs), and one log write per recorded call. When disabled, the only cost is one boolean check.

The primary script itself is compiled through the same hook: with `guard.include_hook=1` you get one `include` line per request naming the entry script. Silence it with a whitelist-free accept (it is log-only) or by not enabling the hook.

## Performance

| Operation                          | Approx. cost          | Notes                                      |
|------------------------------------|-----------------------|--------------------------------------------|
| Request with no hooked calls       | ~0                    | Hook not entered                           |
| Allowed call (log only)            | 10–20 µs              | Main log write                             |
| Blocked call + backtrace           | 30–60 µs              | Only when `backtrace=1`                    |
| Logged call + backtrace (LOG lines)| 30–60 µs              | Only when `backtrace_log=1`               |
| Rule check (< 200 rules)           | 1–5 µs                | Linear scan                                |
| Rule check (≥ 200 rules)           | ~1 µs + k×regexec     | Hash lookup                                |

`max_log_lines_per_request` and `max_log_size` add an integer compare and one `fstat()` per log write. Negligible on local filesystems.

The log stream is cached per path (opened once, `flock` + `fflush` per line) instead of open/`fstat`/close per line: ~2–3 syscalls saved per logged call, which matters exactly in the flood scenario the caps defend against. Rotation is picked up automatically within ~1 s: `create`-style (new inode) reopens the stream, `copytruncate` resumes on the per-write size check. Lines written between a rename and the next revalidation land in the already-rotated file (data preserved, in the old file).

LOG writes can be batched: with `guard.log_buffer=1` (opt-in, default `0`) a LOG line is appended to a request-scoped buffer — no mutex, no `flock`, no `fflush` per event — and the buffer is written with a single `fwrite` at request end, before the next synchronous (BLOCK/ALLOW) line, or when the 64 KiB cap (`guard.log_buffer_size`) is reached. BLOCK/ALLOW lines keep the synchronous path (lock + `flock` + `fflush`) exactly as before, and the default `guard.log_buffer=0` keeps the per-line writes. In `mode=log` under a flood this removes most of the per-event syscall cost while keeping the file in chronological order.

**Per-request startup cost (`RINIT`).** A request that triggers no hooked function does no work in guard except two filesystem checks: the `stat()` of the rules and whitelist files that detects a rules change (two syscalls), and — when `guard.policy_dir` is configured — the `realpath()` of the script path for the directory-policy lookup (a handful of `readlink()` calls, one per path component). `guard.reload_interval=N` removes both from the hot path: each worker performs the `mtime` check and re-resolves the policy paths at most once every N seconds, so every other request runs an `RINIT` without a single guard syscall (measured with `strace` on a worker serving 20 requests: 20 `stat()` + 20 `realpath()` with the default, 1 of each with `reload_interval=60`). The trade-off is latency — a rules change becomes active within N seconds instead of at the next request, and a change in a script path's symlink topology is seen within N seconds — so pick N in the 1–5 s range for a busy pool and leave it at `0` when rules are changed rarely and must apply immediately. `guard_reload()` is never delayed by the interval.

## Security Considerations

### php-guard is not a sandbox

php-guard intercepts a **fixed list** of internal functions and `eval()`. It logs every call and can block some of them. It is **not** a sandbox and **not** a replacement for `disable_functions`, `open_basedir`, or a WAF. It cannot prevent code execution through paths it does not hook, and a determined attacker with PHP code execution will find a bypass.

The correct way to think about php-guard is: **detection, friction, and audit trail**. It raises the cost of opportunistic abuse and makes attacks visible. It is not a defence against a targeted attacker.

### `block_pattern` is a heuristic, not a control

`block_pattern` matches POSIX Extended Regular Expressions against the **stringified** arguments of hooked functions. This is trivially bypassable. For the process functions the extension additionally matches against a **shell-normalized** copy of the arguments (quotes stripped, escapes decoded, `${IFS}` expanded — see [Rules and Whitelist Format](#rules-and-whitelist-format)), which defeats the classic quoting and `${IFS}` evasions listed below. The remaining bypasses are still real:

- **String concatenation.** `exec("ls" . " -la /etc/passwd")` — the pattern matches on the joined string, and any rule that only matches `;`, `|`, or backticks will not fire on a benign command.
- **Base64 decoding.** `exec(base64_decode("..."))` — the arguments to `exec` at the time the hook fires are the *decoded* command. Whether the rule matches then depends on whether the decoded string contains shell metacharacters. If the decoded string is `id`, no rule may match.
- **Character construction.** `exec(chr(105).chr(100))` — the arguments are `id` at hook time, same as the previous case.
- **Shell quoting.** `exec("c'a't /etc/passwd")` — the shell sees `cat`. The raw string seen by PHP (`c'a't /etc/passwd`) will not match a `cat` rule, but the shell-normalized copy **will** — for the seven process functions. Non-process hooks (`eval`, `putenv`, …) have no normalized pass.
- **`${IFS}`.** `exec("cat${IFS}/etc/passwd")` — likewise expanded only in the normalized pass for process functions.
- **Normalization gaps.** The normalizer is best-effort: dash has no ANSI-C quoting (decoding it is over-normalization and fails *safe*), quoting contexts interact in complex ways, and variables other than `${IFS}` are not expanded at all (`cat $HOME/x`, `cat ${HOME}/x`).

If the rule catches the decoded/executed string, you get block. If it does not (because the attacker constructed the string to avoid your pattern), you get through. **Regex-based detection of arbitrary shell commands is not solvable.**

### Recommended posture

1. **Use `block_all` via directory policies for any path that does not legitimately need shell execution or `eval()`.** Upload directories, user-writable directories, generated code paths — these should be `block_all`. `block_all` blocks unconditionally before any regex, so it is not bypassable by argument obfuscation. This is the only mode that is reliably bypass-resistant.
2. **Pair the hook with `disable_functions`** in the FPM pool or Apache configuration for functions that must never exist in that pool:

   ```ini
   php_admin_value[disable_functions] = exec,system,shell_exec,passthru,proc_open,popen,pcntl_exec,dl,putenv
   ```

   `disable_functions` runs at the interpreter level before the guard hook is reached. If a function is disabled, the hook never fires — which is what you want for a "must never be available" function. `block_pattern` is the wrong mechanism for that: regex rules are too weak to enforce "never".

3. **Use `block_pattern` only where `block_all` cannot be used** — typically a shared application directory where the application legitimately calls some `exec()` (e.g. a PDF renderer). In that case, treat `block_pattern` as a heuristic and document to operators that it is best-effort.

4. **The default `guard.empty_rules_action = block` is already fail-closed.** Keep it for production `block_pattern` pools. If the rules file is missing, unreadable, or all rules fail to compile, the extension blocks instead of silently allowing.

5. **Do not expose `guard_reload()` in production.** The directive `guard.allow_runtime_reload` defaults to `0` — leave it. A userland caller who can invoke `guard_reload()` can trigger file reads and mutex acquisition in a hot loop. The rules file is on the trusted computing base; there is no reason to let userland force a reload.

### The rules file is part of the trusted computing base

`guard.rules_file` and `guard.whitelist_file` are `PHP_INI_SYSTEM`, which prevents `ini_set()`. It does not prevent an attacker with filesystem write access from modifying the file contents. The extension enforces part of this at load time — files are opened with `O_NOFOLLOW`, the owner/group must match `guard.policy_owner` / `guard.policy_group` (default `root:root`), world-writable and non-regular files are refused, and files larger than 4 MiB are rejected. Nonetheless, ensure:

- The rules file is owned by root (or the administrative user).
- The rules file is not writable by the PHP worker user or its group.
- The rules directory is not writable by anyone except the admin.

If the PHP worker can write to the rules file, the attacker can rewrite the rules to allow everything and then trigger a reload. (An unreadable, missing or rejected rules file results in `rules_count=0`, at which point the fail-closed `guard.empty_rules_action=block` default takes over.)

### Argument stringification loses information

Rules match against stringified arguments (see the table in [Rules and Whitelist Format](#rules-and-whitelist-format)). Arrays are rendered as bounded summaries (up to 8 elements, depth 1), so `proc_open(['/bin/sh','-c',$cmd])` is visible to rules, but nested structures beyond depth 1 collapse to `<array>` and **objects** are never walked — they appear as `<object>` regardless of their contents. A rule matching `<object>` or a nested `<array>` is not matching the real value. This is a known limitation; the extension does not recursively walk deep structures.

### Log rotation

The extension does not rotate `guard.log_file` or `guard.allow_log_file`. Place them on a rotation-managed path (logrotate, a journald-derived log, or a mounted log volume) or set `guard.max_log_size` and rotate externally. Without one of these, log files grow unbounded.

The log stream is held open across requests and re-validated against the log path's identity (dev/inode) at most once per second, so `logrotate` with `create` is detected within ~1 s and `copytruncate` immediately. A `postrotate` reload is therefore no longer required for correctness — only for reopening after external permission changes.

The Ubuntu package ships an example `/etc/logrotate.d/php<version>-guard` snippet (daily, keep 14, compress, `delaycompress`); uncomment its `postrotate` reload hook if you run PHP-FPM.

The notifier daemon follows rotation on its own: each `PHPGUARD_LOG` entry is tailed with `tail -F`, which re-opens the path by name after a rename/create, so no events are lost mid-rotation. `kill -USR1` (or `systemctl reload php<version>-guard-webhook-notifier` — the unit ships an `ExecReload` for exactly this) asks the daemon for an **immediate re-scan** of the log spec instead of waiting up to 30 s for a wildcard-created file; healthy tails are not restarted, so nothing is re-read or duplicated.

`guard.max_log_size` stops writes when the file exceeds the configured size — this is a safety valve, not a substitute for rotation. Once the threshold is crossed, the extension skips further writes to that path until the file is rotated or truncated.

### Per-request log line cap

`guard.max_log_lines_per_request` bounds the number of guard log lines written per PHP request. After the cap, one `TRUNCATED` line is emitted and further hooked calls are not logged. This bounds the log-flood damage from a single request (e.g. an attacker loop calling `putenv()` a million times in one request).

It does not prevent a distributed attack that opens many requests, each under the cap. For that, combine with `guard.max_log_size` and external log rotation.

### WeCom notifier process isolation

`guard-notifier.py` is a separate process that reads the guard log and forwards events to the WeCom webhook. It is not part of the PHP worker process. Do not merge the notifier into the PHP request path: an attacker who triggers the notifier in-process would gain the same rate-limit exposure as the log path, and would tie notification latency to request latency.

The notifier's own log-parsing and forwarding loop must apply its own rate-limits and deduplication — this is already implemented in `guard-notifier.py`, but operators replacing it should preserve that property.

### `block_all` is the only bypass-resistant mode

`block_all` returns 1 from `guard_check_block()` before any regex is evaluated. It is not bypassable by argument obfuscation because it does not inspect arguments. Every other mode that involves argument matching (`block_pattern`) can be defeated by an attacker who controls the arguments.

For directories where the application does not need shell execution, `block_all` via a policy file is strictly stronger than `block_pattern`. Prefer it whenever the business logic allows.

### Log injection and CRLF

`guard_escape()` escapes `\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, and `?` before writing to the log, and every other C0 control character (0x01–0x1f) as well as DEL as `\xNN` — ESC in particular (`\x1b`), which is a terminal-injection vector for `tail -f`, `less` and `journalctl`. This preserves the `|`-delimited field structure and prevents a forged log record from a field that contains a newline. Downstream parsers must not treat escaped sequences like `\n` inside a field as a record delimiter — they are literal text. Bytes `0x80`–`0xff` (non-UTF-8 payload) pass through unchanged, so treat the log as bytes, not UTF-8.

The webhook notifier is responsible for its own content escaping if it forwards raw log lines. The current `guard-notifier.py` builds WeCom markdown and escapes every interpolated field (backticks, asterisks, brackets, parentheses), truncates and rate-limits — verify with the WeCom API if you change the message format.

## Known Limitations

### Uncovered execution sinks

php-guard hooks a fixed list of internal functions and `eval()`. The following known execution sinks are **not** hooked:

- `error_log()` — usable in `LD_PRELOAD`-style attacks when called with message type 1 (see "The `putenv` / `LD_PRELOAD` chain" above). Too commonly used for ordinary diagnostics to be on the blockable hook list; enable log-only visibility with `guard.error_log_hook=1`.
- `FFI::cdef()` — usable from a web request only when `ffi.enable=true` in `php.ini`. The default `preload` blocks it. The extension emits a startup warning when `ffi.enable` is `true`.
- `ReflectionFunction` — a reflection API, not an execution sink on its own. Only exploitable in combination with another primitive.
- `create_function()` — PHP 7.x only; removed in PHP 8.0.
- `include` / `require` of an attacker-controlled file — this is a distinct code-execution path and is outside the scope of the **blockable** hooks. `eval()` is hooked; `include`/`require` only gets the log-only visibility hook `guard.include_hook=1`.

`imap_open()` (CVE-2018-19518 — the mailbox string reaches c-client, which may invoke `rsh`/`ssh`) **is** hooked since 0.0.4-alpha, whenever the `imap` extension is loaded: rules match the stringified mailbox argument (see the examples in [Rules and Whitelist Format](#rules-and-whitelist-format)). The startup warning emitted when `imap` is loaded therefore asks for rules or a directory policy to cover it rather than calling it an uncovered sink.

**The hook list cannot be complete.** A denylist of internal functions always has bypasses. The extension does not claim to be a sandbox or a complete execution filter.

### The `putenv` / `LD_PRELOAD` chain

`putenv()`, `mail()` and `mb_send_mail()` **are** hooked (blockable). `error_log()` is **not** blockable — it only has the opt-in log-only hook `guard.error_log_hook=1`. The chain is:

1. Attacker calls `putenv("LD_PRELOAD=/path/to/evil.so")`.
2. Attacker calls `mail()` (or `mb_send_mail()` or `error_log(..., 1, ...)`).
3. PHP's `php_mail()` spawns `sendmail_path`, which inherits `LD_PRELOAD` and loads `evil.so`, running the attacker's constructor outside PHP's restrictions.

`mail()` and `mb_send_mail()` are hooked, so both steps are visible in the guard log; in blocking modes the chain breaks at either step (`putenv` is not a whitelist match for the attacker, and the `mail` call can be blocked by a 5th-parameter rule). When `guard.error_log_hook=1` is on, the `error_log(..., 1, ...)` variant is at least logged; it is never blocked. With `guard.redact_putenv=1` (default) the logged `putenv()` line shows the ERE shape of the value (for `/tmp/evil.so` that is `[a-z/.]{12}`) instead of the library path, so the payload itself does not end up in the log — the rule match is unaffected.

The chain is exploitable from a web SAPI (FPM, Apache mod_php, CGI) when all three conditions hold: `putenv()` is callable, a sendmail-compatible binary exists at `sendmail_path`, and the attacker can write a `.so` to a readable path.

Because `putenv()` is hooked, `block_all` and `block_pattern` (with a rule matching `putenv`) **do** break the chain at step 1. The gap is that a pattern-based rule could miss the `putenv` call if the attacker obfuscates its argument. `block_all` on directories that do not need `putenv` is the recommendation.

### Argument stringification

Rules match against the stringified representation of arguments, not the real values. See the table in [Rules and Whitelist Format](#rules-and-whitelist-format). Arrays are rendered as bounded summaries (up to 8 elements, depth 1) — sufficient for `proc_open`/`pcntl_exec` argv, but nested arrays collapse to `<array>` and **objects** always appear as `<object>` and are never walked.

### Failed regexes are silently ignored

If `regcomp()` fails on a rule line, a warning is emitted and the rule is ignored. If every rule in the file fails to compile, `rules_count` becomes 0 and the `guard.empty_rules_action` policy applies. With the default `empty_rules_action=block`, this fails closed (blocks). The legacy `allow` value would silently disable blocking. The same applies to lines rejected by the condition validation (unknown field, unterminated quote, stray token).

### Auto-reload timing

Rules and whitelist are reloaded in `RINIT` when the file `mtime` changes. There is a window between writing the file and the next request's `RINIT` where the new rules are not yet active. There is also a race: `mtime` resolution is coarse on some filesystems (1 s), so a fast modify-modify cycle can be missed. Directory policies are loaded only at `MINIT` — changes require an FPM reload.

With `guard.reload_interval=N` the first window grows to at most N seconds per worker (the `mtime` check itself is skipped between intervals); the second race is unchanged, and `guard_reload()` remains immediate. The mtime of both files is recorded when they are loaded, so the first request after a worker start does not re-load a rules file it has just read (rule warnings are printed once at startup, not once per phase).

### `assert()` is legacy

`assert()` is hooked for historical reasons. On PHP 7.2+ it does not evaluate string arguments as code by default (`zend.assertions` controls compilation, and string evaluation was removed in PHP 7.2). The hook is harmless but provides no protection on modern PHP. Do not rely on it.

### Backtrace is bounded

Backtrace is limited to 5 frames and ignores arguments. It is intended for identifying the caller site, not for full forensic reconstruction.

### `request_id` uniqueness

`request_id` is generated **lazily, on the first logged event of a request** (not in `RINIT`) — a request that never triggers a hooked function never pays for the entropy draw, the clock read or the formatting. With `guard.incoming_request_id_header` set and the header present, the proxy-supplied value replaces the generated id (validated to printable ASCII without log-line separators, at most 128 bytes, so a client cannot forge or split guard lines); otherwise the format below is used.

The generated id is `<boot16>-<rnd16>-<pid>-<nanoseconds>-<counter>`: the first 16 hex chars of `/proc/sys/kernel/random/boot_id` (unique per host-boot), 64 fresh random bits from `getrandom(2)` (falling back to `/dev/urandom`), the pid, a nanosecond timestamp and a per-process counter. The boot segment guarantees uniqueness between hosts and boots even on the degraded fallback (the same pid in the same second on two hosts would otherwise collide).

The fallback is only reachable when both `getrandom(2)` and `/dev/urandom` fail — effectively a broken host. In that case the random segment mixes the time, the pid, a stack address (ASLR-randomised) and `rand()` instead of the previous `time() ^ rand()` (whose `rand()` is seeded with a constant on glibc and trivially guessable), and the extension emits a one-shot `E_WARNING` ("request_id entropy degraded … falling back to weak sources") so the degraded process is visible. The fallback is still not cryptographic: on that path treat `request_id` as a correlation aid, not a globally unique primary key, and never as a security token.

### Log-only visibility hooks (include/require, error_log)

Two opt-in hooks extend the audit trail to the remaining RCE entry paths without taking any blocking decision:

- **`guard.include_hook=1`** — hooks `zend_compile_file`, the compile step of every `include`/`require`. Each included path is checked against (a) a built-in indicator set (`"://"` — catches `php://input`, `php://filter`, `data://`, `phar://`, `zip://`, remote URLs — `/tmp/`, `/dev/shm`, `/proc/`) and (b) any loaded rules whose function name is `include`. A hit is recorded as a `LOG` line with the function name `include`, the path as the argument, and the matched rule or `(include_indicator:…)`. This shows **which attacker-controlled file was executed** — the usual webshell entry path — complementing the exec-family hooks that show what the shell then *did*.
- **`guard.error_log_hook=1`** — hooks `error_log()` (log-only; `error_log(..., 1, ...)` is the remaining `putenv()`/`LD_PRELOAD` chain receiver). Every call is recorded as a `LOG` line.

Both are OFF by default and never block, regardless of `guard.mode` (except `none`, which disables them too). Cost when enabled: a few `strstr` calls plus one rule evaluation per include (~1–5 µs), and one log write per recorded call. When disabled, the only cost is one boolean check.

The primary script itself is compiled through the same hook: with `guard.include_hook=1` you get one `include` line per request naming the entry script. Silence it with a whitelist-free accept (it is log-only) or by not enabling the hook.

## Performance for the new caps

`guard.max_log_lines_per_request` and `guard.max_log_size` add an integer compare per log write and, while `guard.max_log_size` is enabled, one `fstat()` per write for the size check — the log stream itself is opened once per path and kept open (see [Performance](#performance)), so there is no open/close per line. The `fstat()` is negligible on local filesystems. In high-rate `log` mode, consider setting `max_log_lines_per_request` low (e.g. 50) to reduce the total write rate. `guard.max_arg_length` bounds the worst-case per-call capture work (stringify + escape + regex), which is the more important cap under a flood. Secret redaction (`guard.log_request_vars`, `guard.redact_putenv`) runs only on the log copy and only for secret-looking keys, so it adds no cost to rule matching.

## Design Notes

- Whitelist takes precedence over blacklist.
- Hash table is built only when the rule count reaches 200; `*` (any-function) rules are kept in a side list walked after the hash lookup instead of disabling the index.
- `request_id` is generated lazily on the first logged event (not in RINIT) as `<boot16>-<rnd16>-<pid>-<ns>-<counter>` (boot_id prefix + 64 random bits via `getrandom(2)`/`/dev/urandom`; the weak fallback mixes pid, a stack address and `rand()` and warns once) and released in RSHUTDOWN. A configured `guard.incoming_request_id_header` replaces it with the proxy/APM value (strictly validated).
- Request context (`$_SERVER` values) is resolved lazily per logged event (`ensure_server_loaded()`); a request with no hooked calls and no log lines touches no superglobal and no entropy source.
- Hook dispatch is a direct `zif_handler` replacement installed at MINIT (`zend_compile_string`/`zend_compile_file` are pointer-swapped too) — no `zend_execute_ex` override, so the Zend VM/JIT optimizations stay enabled.
- Directory policies resolve once per request in `RINIT` into module globals (`guard.mode`, `guard.allow_log_file`); hooked calls read them via plain global reads — there is no per-call prefix traversal. With `guard.reload_interval > 0` the `realpath()` of the script path is cached per script path (8 entries) and the cache is dropped at most once per interval, which bounds the staleness of a symlink-topology change to the interval.
- `guard.reload_interval` also throttles the rules/whitelist `mtime` check: a `CLOCK_MONOTONIC` timestamp of the last check is kept per process (an atomic; a compare-exchange lets one ZTS thread run the check), and every load path — `MINIT`, the auto-reload and `guard_reload()` — restarts the window. The file mtimes are recorded at load time, so the first `RINIT` after `MINIT` no longer re-reads the rules file.
- `pcntl_fork()` is hooked transparently: in the child the inherited copy of the request's LOG buffer is discarded, so buffered LOG lines are never written by two processes. No rule evaluation or logging happens in that hook.
- LOG lines can be buffered per request (`guard.log_buffer=1`, opt-in; 64 KiB cap) and written in one batch; by default every line is written synchronously, and BLOCK/ALLOW/TRUNCATED always stay synchronous.
- HTTP headers are cached per request: the cache is built lazily on the first `header`/`user_agent` condition evaluation of a request and freed in RSHUTDOWN; requests whose rules need no headers never build it.
- All special characters in arguments and rules are escaped before logging (every C0 control and DEL as `\xNN`).
- Process-function calls are matched twice (raw and shell-normalized argument string) in `block_pattern` mode only; in `log`/`block_all` the normalized copy is never used and the pass is skipped. Both passes are bounded by `guard.max_arg_length`. The decode step inside the normalizer runs only when the command contains a decoder (`base64`/`base32`/`xxd -r`/`openssl … -d`, `rev`, or an interpreter with an inline-code flag), never executes anything, and is bounded: 4 tokens and 8 embedded runs per text, nesting depth 3, 8 KiB of inflate output per blob, 32 KiB of appended payload per call; decoded text is only ever appended to the match subject, never executed or logged.
- Secret redaction never feeds the matcher: rules see the raw stringified arguments, the ERE shape is produced only for the log copy.
- ZTS mutex protects all rule-table mutations and lookups; the flags read without the mutex (`guard_need_headers`, `guard_need_bt_file`, `guard_include_rules_present`, the one-shot `openlog()` flag) are C11 atomics.
- An additional always-available mutex serializes log writes within a process.
- The module entry is registered as `"guard"`.
- `guard.rules_file`, `guard.whitelist_file`, and `guard.policy_dir` are **trusted computing base** paths. They must not be writable by the PHP worker user. `PHP_INI_SYSTEM` prevents `ini_set()` but does not prevent filesystem write access by an attacker who already has code execution. The loader itself enforces `O_NOFOLLOW`, owner/group and world-writability checks, and a 4 MiB size limit on these files — and the same owner/mode checks on the policy directory itself.
- `block_all` is the only mode that is not bypassable by argument obfuscation.
- `guard_reload()` is intentionally disabled by default (`allow_runtime_reload=0`) so userland code cannot trigger reloads.
- Log rotation is the operator's responsibility; the extension does not rotate (the package ships a logrotate example).

---

For the complete implementation see the [Source layout](#source-layout) table above — `guard.c`, `guard_log.c`, `guard_policy.c`, `guard_rules.c` and their headers — plus `config.m4`, `build.sh`, `Makefile`, `tools/package.sh`, `packaging/`, and `guard-notifier.py` in the repository.

Source of the APT repository and signing key: https://github.com/wieslawgolec/php-guard-apt
