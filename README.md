# php-guard

**php-guard** is a PHP extension that hooks a set of dangerous functions and `eval()`, logs every call, and can optionally block them according to configurable POSIX Extended Regular Expression rules.  
It supports PHP 7.0 through 8.7 (including the current git master).

**Current version:** 0.0.4-alpha

## Features

- Hooks dangerous functions: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`, `mb_send_mail`, `imap_open` (when the imap extension is loaded), and `eval()`.
- **Log-only visibility hooks** (off by default): `guard.include_hook=1` records `include`/`require` of attacker-controlled paths (stream wrappers such as `php://filter`, `/tmp` staging) in the guard log — the log line shows *which* attacker path got executed; `guard.error_log_hook=1` records `error_log()` calls. Both never block, so they cannot take down a busy application.
- Operating modes: `log`, `block_all` (unconditionally blocks before any regex — the only bypass-resistant mode), `block_pattern`, plus explicit `none`/`disabled`.
- Secure directory policy system (`guard.policy_dir`) for per-path overrides (longest prefix match; loaded at MINIT with ownership checks and `O_NOFOLLOW`).
- **Per-rule `action=log`**: mark individual rules as log-only for a staged rollout from `log` to `block_pattern` — a matching `action=log` rule records its rule text and allows the call, but never shadows a blocking rule (blocking always wins, regardless of rule order).
- **Extended rule / whitelist syntax**: optional `field=pattern` conditions after the function and argument pattern. Supported fields: `file`, `backtrace_file`, `header`, `header.<Name>`, `user_agent`. Glob wildcards (`*`) and quoted values supported. Conditions are ANDed. Fully backward compatible with classic two-token rules.
- **Shell-normalized matching**: for the process-execution functions (`exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) rules are also evaluated against a shell-normalized copy of the arguments — quotes stripped, `\x`/octal and `$'…'` ANSI-C escapes decoded, `${IFS}`/`$IFS` expanded, unquoted newlines/tabs folded — so `c'a't` and `cat${IFS}` obfuscations still hit plain rules.
- **Bounded array rendering**: array arguments render as `[elem1 elem2 …]` (up to 8 elements) instead of opaque `<array>`, making `proc_open('/bin/sh','-c',$cmd)` and `pcntl_exec` argv visible to rules. String keys render as `key=value`, so env maps like `proc_open(..., ['LD_PRELOAD' => $path])` are visible to rules too.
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
- Optional WeCom (WeChat Work) webhook notifier with deduplication, batching, rate-limit handling, source labelling (`src: …`), secret redaction, and webhook host allow-listing. **Ships as an opt-in Ubuntu systemd service**: the package carries the raw material under `/usr/share/php-guard/<ver>/`, and `install-notifier.sh` installs the script + sample config into `/etc/php-guard/<ver>/` plus a **disabled** `php<ver>-guard-notifier.service` unit; the notifier script has a `--test` mode (send a test message to every configured webhook) and an offline `--check` mode, `PHPGUARD_LOG` accepts a comma-separated list of log files with wildcards (covers CLI PHP runs by normal users, whose guard log is not the global file), per-channel function filters (`LOG_FUNC_FILTER` / `BLOCK_FUNC_FILTER`) and whitelist/blacklist hit filtering for LOG notices (`LOG_HIT_FILTER`) can narrow the LOG/BLOCK channels without ever silencing them, every notice, `--check` and `--test` reports the php-guard version (templated from `guard.c`), messages can be switched between English, Chinese (中文) and Polish (polski) via `NOTIFIER_LANG` / `--lang`, and an unconfigured service cannot restart-loop (exit code 2 + `RestartPreventExitStatus=2`).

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
- Log format (including CLI context)
- Building and installing (single-version and multi-version)
- APT repository installation
- Performance considerations
- Security notes and known limitations
- WeCom notifier setup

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

### Optional: WeCom notifier as a systemd service (Ubuntu)

The WeCom notifier is **not installed by default** — plain `apt install php8.6-guard` places nothing notifier-related into `/etc` and enables no service. The package ships the raw material under `/usr/share/php-guard/8.6/` instead. To opt in:

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
```

This installs the notifier script and a sample configuration (`/etc/php-guard/8.6/notifier.env`, mode 0600, never overwritten on re-install) plus the systemd unit `/etc/systemd/system/php8.6-guard-notifier.service` — **disabled** — and prints the next-step commands. Then:

1. Put your webhook URL(s) into the configuration (`WECOM_URL_BLOCK` is required).
2. Verify the configured URLs actually work — sends one test message per configured webhook:

   ```bash
   sudo python3 /etc/php-guard/8.6/guard-notifier.py --test
   ```

3. Enable and start the service:

   ```bash
   sudo systemctl enable --now php8.6-guard-notifier
   ```

Manage it with `systemctl start/stop/restart/status/disable php8.6-guard-notifier`. While the configuration is missing or still contains the sample placeholder, the service refuses to run (exit code 2, `RestartPreventExitStatus=2` in the unit) instead of restart-looping — `journalctl -u php8.6-guard-notifier` shows what to fix, and `sudo python3 /etc/php-guard/8.6/guard-notifier.py --check` validates the configuration offline. See the documentation for details.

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
| Configure WeCom notifications | [Notifier](guard-notifier.py), [sample settings](notifier.env.example) | `python3 guard-notifier.py --check` validates the configuration offline. |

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

## Support the project

If this plugin saves you time, you can support development:

- **GitHub Sponsors:** [github.com/sponsors/wieslawgolec](https://github.com/sponsors/wieslawgolec)
- **Buy Me a Coffee:** [buymeacoffee.com/wieslawgolec](https://buymeacoffee.com/wieslawgolec)

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for the full text.
