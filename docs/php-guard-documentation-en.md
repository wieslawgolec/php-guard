# php-guard — PHP Security Guard Extension

**Version 0.0.1-alpha** (first release)  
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

The extension is regularly tested against PHP 8.6 (GA) and 8.7 (git master).

## Features

- Hooks the listed dangerous functions and `eval()`.
- Three main operating modes plus an explicit `none`/`disabled` state.
- Directory policies via `policy.d/` (INI-style files that override mode and allow-log per path prefix; longest match wins).
- Extended rule matching on additional call context fields: `file`, `backtrace_file`, `header`, `header.<Name>`, and `user_agent`. Conditions are optional, ANDed, and accept `*` as a glob wildcard or as a whole-value no-op. Values may be quoted to preserve spaces and shell metacharacters.
- Per-request log line cap (`guard.max_log_lines_per_request`, default 1000); after the cap, one `TRUNCATED` line is emitted and further lines are suppressed for that request.
- Log file size cap (`guard.max_log_size`, default 104857600 = 100 MiB); writes are skipped with a single warning until the file is rotated.
- `guard_reload()` gated by `guard.allow_runtime_reload` (default `0`).
- Startup warnings when `ffi.enable=true`, or when `imap` / `mailparse` extensions are loaded (uncovered sinks — see Known Limitations).
- `guard.empty_rules_action` (`allow` / `block` / `log`) controls behaviour when no usable rules are loaded (**default `block`** — fail-closed).
- Optional separate allow-log file.
- Automatic rules reload when the rules or whitelist file mtime changes (checked in RINIT).
- Fast path for small rule sets; hash index when ≥ 200 rules.
- Thread-safe rule access on ZTS builds (mutex-protected).
- Additional process-wide mutex for serializing log writes.
- Robust argument extraction and improved escaping (`\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`).
- Warning logged when a regex fails to compile (rule is ignored).
- Optional WeCom (WeChat Work) webhook notifier with deduplication, batching, and rate-limit handling.
- Default rules path: `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- Default policy directory: `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- Default log path: `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`

## Installation

### APT Repository (recommended)

Official Debian packages are published to a signed APT repository hosted on GitHub Pages.

- **Repository URL:** https://wieslawgolec.github.io/php-guard-apt
- **Signing key:** https://wieslawgolec.github.io/php-guard-apt/KEY.gpg
- **Package name:** `phpX.Y-guard` (e.g. `php8.6-guard`) — provides the virtual package `php-guard`
- **Supported Ubuntu releases:** 22.04 (`jammy`), 24.04 (`noble`), 26.04 (`resolute`)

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
- postinst enables the module for all SAPIs via `phpenmod`
- prerm disables it via `phpdismod`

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

## Configuration

### php.ini (system)

```ini
extension=guard.so

guard.log_file=/var/log/php-8.6-guard.log
guard.rules_file=/etc/php-guard/8.6/rules.conf
guard.whitelist_file=
guard.allow_log_file=
guard.policy_dir=/etc/php-guard/8.6/policy.d
guard.policy_owner=root
guard.policy_group=root
guard.mode=log
guard.backtrace=0
guard.empty_rules_action=block
guard.allow_runtime_reload=0
guard.max_log_lines_per_request=1000
guard.max_log_size=104857600
```

All settings are `PHP_INI_SYSTEM` (including `guard.mode`). Directory-specific overrides are handled by policy files, not `.user.ini`.

Default values:

- `guard.log_file` → `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`
- `guard.rules_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- `guard.policy_dir` → `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- `guard.policy_owner` / `guard.policy_group` → `root`
- `guard.mode` → `log`
- `guard.backtrace` → `0`
- `guard.empty_rules_action` → `block`
- `guard.allow_runtime_reload` → `0` (disabled)
- `guard.max_log_lines_per_request` → `1000`
- `guard.max_log_size` → `104857600` (100 MiB)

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
- Ownership is checked against `guard.policy_owner` and `guard.policy_group` (default `root:root`). Unresolvable owner/group or a policy directory inside `DOCUMENT_ROOT` aborts policy loading.
- `path` must be an absolute prefix (no trailing slash after canonicalization).

This is the recommended way to apply `block_all` to untrusted directories.

## Rules and Whitelist Format

Both files use the same format. One rule per line:

```text
<function> <args_pattern> [field=pattern ...]
```

- The first two tokens keep their historic meaning: function name and POSIX Extended Regular Expression against the stringified arguments.
- Every further token is an optional `key=value` condition. All conditions on a line are ANDed.
- Empty lines and lines starting with `#` are ignored.
- Pattern `*` or an empty pattern in the args position matches everything (wildcard).
- Patterns for the args position are POSIX Extended Regular Expressions (`REG_EXTENDED | REG_NOSUB`).
- If regcomp fails the rule is ignored and a warning is emitted.
- A malformed or unknown condition causes the whole line to be rejected at load time, with a warning — a typo never silently widens or drops a constraint.

## Supported condition fields

| Field                  | Matches								|
|------------------------|----------------------------------------------------------------------|
| header=<glob>		 | The whole serialized HTTP header blob				|
| header.<Name>=<glob>	 | One specific header. <Name> is matched case-insensitively		|
| user_agent=<glob>	 | The raw User-Agent header value					|
| file=<glob>	         | The file the call was made from (nearest user frame)			|
| backtrace_file=<glob>	 | The file from the nearest backtrace frame				|

Additional fields are not checked unless written. A rule that constrains only `file` does not consult headers; you do not need to add `header=*` as a filler.

## Wildcards and quoting

- `*` as a whole value is a no-op: the condition matches anything and is ignored. This is accepted for readability, but a condition that matches everything has no effect; omitting it is cleaner.
- Inside a value, `*` is a glob wildcard (via `fnmatch()`) and also matches `/` in paths.
- Header names are normalized to lowercase at parse time (RFC 9110). Header values are matched case-sensitively.
- Values may be quoted with `"..."` or `'...'` to keep spaces, `;`, `|`, and other shell metacharacters in a single token. Inside double quotes, `\"`, `\\`, `\n`, and `\t` are recognized; any other backslash sequence is kept literally so regex patterns survive unchanged.
- A `#` at the start of a token (start of line or after whitespace, outside quotes) starts a comment running to end of line.

## Examples

```text
# Legacy two-token rule, unchanged
exec        (.*)(;|\||&&|\$\(|`)(.*)
# Constrain to a specific directory; headers are not consulted
exec        (.*)(;|\||&&)(.*)    file=/var/www/upload/*
# Require two specific headers
exec        (.*)(;|\||&&)(.*)    header.User-Agent=*curl*    header.X-Requested-With=XMLHttpRequest
# Whole header blob substring
eval        *                    header=*internal-proxy*
# Quoted regex containing spaces and semicolons
exec        "(.*)(&& |\|\| |;)(.*)"    file=/var/www/app/*
# Any function, any arguments, constrained by file
*           *                    file=/var/www/app/*
```

Whitelist entries override blacklist matches for the same function and use the same syntax:

```text
exec        *                    header.User-Agent=*internal-monitor*    file=/var/www/app/*
```

## Log Format

```text
[2026-12-24 15:00:00] | 12345 | 12345-1703250000123456 | 192.168.1.100 | example.com | /index.php | GET | Mozilla/5.0 | exec | ls \| grep foo | /var/www/app.php:42 | BLOCK	(.*)(;|\||&&|\$\(|`)(.*)	@index.php:12 >> handle@/var/www/app.php:38 >> exec@/var/www/app.php:42
```

12 pipe-separated fields; the last field contains three tab-separated values: `action`, `rule`, `backtrace`.

Special characters in arguments and rules are escaped before logging (`\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, `?`).

## WeCom Notifier

See `guard-notifier.py` and `notifier.env.example`.

Key behaviour: required `WECOM_URL_BLOCK`, optional allow/log webhooks, deduplication, batching, rate-limit handling, content truncation. Runs as a separate process — do not merge it into the PHP request path.

## Performance

| Operation                          | Approx. cost          | Notes                                      |
|------------------------------------|-----------------------|--------------------------------------------|
| Request with no hooked calls       | ~0                    | Hook not entered                           |
| Allowed call (log only)            | 10–20 µs              | Main log write                             |
| Blocked call + backtrace           | 30–60 µs              | Only when `backtrace=1`                    |
| Rule check (< 200 rules)           | 1–5 µs                | Linear scan                                |
| Rule check (≥ 200 rules)           | ~1 µs + k×regexec     | Hash lookup                                |

`max_log_lines_per_request` and `max_log_size` add an integer compare and one `fstat()` per log write. Negligible on local filesystems.

## Security Considerations

### php-guard is not a sandbox

php-guard intercepts a **fixed list** of internal functions and `eval()`. It logs every call and can block some of them. It is **not** a sandbox and **not** a replacement for `disable_functions`, `open_basedir`, or a WAF. It cannot prevent code execution through paths it does not hook, and a determined attacker with PHP code execution will find a bypass.

The correct way to think about php-guard is: **detection, friction, and audit trail**. It raises the cost of opportunistic abuse and makes attacks visible. It is not a defence against a targeted attacker.

### `block_pattern` is a heuristic, not a control

`block_pattern` matches POSIX Extended Regular Expressions against the **stringified** arguments of hooked functions. This is trivially bypassable. Concrete examples of bypasses against typical `exec` rules such as `exec  (.*)(;|\||&&|\$\(|`)(.*)`:

- **String concatenation.** `exec("ls" . " -la /etc/passwd")` — the pattern matches on the joined string, and any rule that only matches `;`, `|`, or backticks will not fire on a benign command.
- **Base64 decoding.** `exec(base64_decode("..."))` — the arguments to `exec` at the time the hook fires are the *decoded* command. Whether the rule matches then depends on whether the decoded string contains shell metacharacters. If the decoded string is `id`, no rule may match.
- **Character construction.** `exec(chr(105).chr(100))` — the arguments are `id` at hook time, same as the previous case.
- **Shell quoting.** `exec("c'a't /etc/passwd")` — the shell sees `cat`. The string seen by PHP is `c'a't /etc/passwd` and a rule designed to catch `cat` will not fire.
- **`${IFS}`.** `exec("cat${IFS}/etc/passwd")` — same problem.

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

`guard.rules_file` and `guard.whitelist_file` are `PHP_INI_SYSTEM`, which prevents `ini_set()`. It does not prevent an attacker with filesystem write access from modifying the file contents. Ensure:

- The rules file is owned by root (or the administrative user).
- The rules file is not writable by the PHP worker user or its group.
- The rules directory is not writable by anyone except the admin.

If the PHP worker can write to the rules file, the attacker can rewrite the rules to allow everything and then trigger a reload.

### Argument stringification loses information

Rules match against stringified arguments. The stringification used by php-guard maps:

| Argument type | Representation          |
|---------------|-------------------------|
| string        | Its bytes               |
| int           | Decimal digits          |
| float         | Decimal (via `serialize_precision`) |
| bool          | `true` / `false`        |
| null          | `null`                  |
| array         | `<array>`               |
| object        | `<object>`              |
| reference     | `<reference>`           |

A rule that matches on `<object>` or `<array>` is not matching the real value. Two arrays containing the same shell command will not be inspected — they will appear as `<array>` to the rule layer. This is a known limitation; the extension does not recursively walk array or object arguments.

### Log rotation

The extension does not rotate `guard.log_file` or `guard.allow_log_file`. Place them on a rotation-managed path (logrotate, a journald-derived log, or a mounted log volume) or set `guard.max_log_size` and rotate externally. Without one of these, log files grow unbounded.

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

`guard_escape()` escapes `\n`, `\r`, `\t`, `\\`, `|`, `\0`, `<`, `>`, and `?` before writing to the log. This preserves the `|`-delimited field structure and prevents a forged log record from a field that contains a newline. Downstream parsers must not treat escaped sequences like `\n` inside a field as a record delimiter — they are literal text.

The webhook notifier is responsible for its own content escaping if it forwards raw log lines. The current `guard-notifier.py` truncates and rate-limits but does not re-escape — verify with the WeCom API if the content field is HTML- or markdown-parsed.

## Known Limitations

### Uncovered execution sinks

php-guard hooks a fixed list of internal functions and `eval()`. The following known execution sinks are **not** hooked:

- `mail()`, `mb_send_mail()`, `error_log()` — all can be used in `LD_PRELOAD`-style attacks (see "The `putenv` / `LD_PRELOAD` chain" below).
- `imap_open()` — CVE-2018-19518 style RCE via crafted mailbox strings.
- `FFI::cdef()` — usable from a web request only when `ffi.enable=true` in `php.ini`. The default `preload` blocks it. The extension emits a startup warning when `ffi.enable` is `true`.
- `ReflectionFunction` — a reflection API, not an execution sink on its own. Only exploitable in combination with another primitive.
- `create_function()` — PHP 7.x only; removed in PHP 8.0.
- `include` / `require` of an attacker-controlled file — this is a distinct code-execution path and is outside the extension's scope. `eval()` is hooked; `include`/`require` is not.

**The hook list cannot be complete.** A denylist of internal functions always has bypasses. The extension does not claim to be a sandbox or a complete execution filter.

### The `putenv` / `LD_PRELOAD` chain

`putenv()` **is** hooked. `mail()`, `mb_send_mail()`, and `error_log()` **are not**. The chain is:

1. Attacker calls `putenv("LD_PRELOAD=/path/to/evil.so")`.
2. Attacker calls `mail()` (or `mb_send_mail()` or `error_log(..., 1, ...)`).
3. PHP's `php_mail()` spawns `sendmail_path`, which inherits `LD_PRELOAD` and loads `evil.so`, running the attacker's constructor outside PHP's restrictions.

The chain is exploitable from a web SAPI (FPM, Apache mod_php, CGI) when all three conditions hold: `putenv()` is callable, a sendmail-compatible binary exists at `sendmail_path`, and the attacker can write a `.so` to a readable path.

Because `putenv()` is hooked, `block_all` and `block_pattern` (with a rule matching `putenv`) **do** break the chain at step 1. The gap is that a pattern-based rule could miss the `putenv` call if the attacker obfuscates its argument. `block_all` on directories that do not need `putenv` is the recommendation.

### Argument stringification

Rules match against the stringified representation of arguments, not the real values. See the table in Security Considerations. `array` and `object` arguments appear as `<array>` / `<object>` and are not walked. A rule matching `<object>` is not matching the real value.

### Failed regexes are silently ignored

If `regcomp()` fails on a rule line, a warning is emitted and the rule is ignored. If every rule in the file fails to compile, `rules_count` becomes 0 and the `guard.empty_rules_action` policy applies. With the default `empty_rules_action=block`, this fails closed (blocks). The legacy `allow` value would silently disable blocking.

### Auto-reload timing

Rules and whitelist are reloaded in `RINIT` when the file `mtime` changes. There is a window between writing the file and the next request's `RINIT` where the new rules are not yet active. There is also a race: `mtime` resolution is coarse on some filesystems (1 s), so a fast modify-modify cycle can be missed. Directory policies are loaded only at `MINIT` — changes require an FPM reload.

### `assert()` is legacy

`assert()` is hooked for historical reasons. On PHP 7.2+ it does not evaluate string arguments as code by default (`zend.assertions` controls compilation, and string evaluation was removed in PHP 7.2). The hook is harmless but provides no protection on modern PHP. Do not rely on it.

### Backtrace is bounded

Backtrace is limited to 5 frames and ignores arguments. It is intended for identifying the caller site, not for full forensic reconstruction.

### `request_id` uniqueness

`request_id` is generated as `pid-nanoseconds-counter`. It is unique per process and per request, but two workers on different hosts can produce the same `request_id` for the same nanosecond if their clocks are aligned and the counter happens to match. Treat `request_id` as a correlation aid, not a globally unique primary key.

### Performance for the new caps

`guard.max_log_lines_per_request` and `guard.max_log_size` add an integer compare per log write and one `fstat()` per `guard_open_log()` call. The `fstat()` on every write is negligible on local filesystems but adds a syscall per hooked call. In high-rate `log` mode, consider setting `max_log_lines_per_request` low (e.g. 50) to reduce the total write rate.

## Design Notes

- Whitelist takes precedence over blacklist.
- Hash table is built only when the rule count reaches 200.
- `request_id` is generated in RINIT as `pid-nanoseconds-counter` and released in RSHUTDOWN.
- All special characters in arguments and rules are escaped before logging.
- ZTS mutex protects all rule-table mutations and lookups.
- An additional always-available mutex serializes log writes within a process.
- The module entry is registered as `"guard"`.
- `guard.rules_file`, `guard.whitelist_file`, and `guard.policy_dir` are **trusted computing base** paths. They must not be writable by the PHP worker user. `PHP_INI_SYSTEM` prevents `ini_set()` but does not prevent filesystem write access by an attacker who already has code execution.
- `block_all` is the only mode that is not bypassable by argument obfuscation.
- `guard_reload()` is intentionally disabled by default (`allow_runtime_reload=0`) so userland code cannot trigger reloads.
- Log rotation is the operator's responsibility; the extension does not rotate.

---

For the complete implementation see `guard.c`, `config.m4`, `build.sh`, `Makefile`, `tools/package.sh`, `packaging/`, and `guard-notifier.py` in the repository.

Source of the APT repository and signing key: https://github.com/wieslawgolec/php-guard-apt
