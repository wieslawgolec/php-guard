# php-guard

**php-guard** is a PHP extension that hooks a set of dangerous functions and `eval()`, logs every call, and can optionally block them according to configurable POSIX Extended Regular Expression rules.  
It supports PHP 7.0 through 8.7 (including the current git master).

**Current version:** 0.0.1-alpha (first release)

## Features

- Hooks dangerous functions: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, and `eval()`.
- Operating modes: `log`, `block_all` (unconditionally blocks before any regex — the only bypass-resistant mode), `block_pattern`, plus explicit `none`/`disabled`.
- Secure directory policy system (`guard.policy_dir`) for per-path overrides (longest prefix match; loaded at MINIT with ownership checks and `O_NOFOLLOW`).
- Extended rule syntax (rules and whitelist): optional `field=pattern` conditions after the function and argument pattern. Supported fields: `file`, `backtrace_file`, `header`, `header.<Name>`, `user_agent`. Glob wildcards (`*`) and quoted values supported. Conditions are ANDed. Backward compatible with the classic two-token format.
- Configurable behaviour when no usable rules exist in `block_pattern` mode (`guard.empty_rules_action`, **default `block`** — fail-closed).
- Per-request log line cap (`guard.max_log_lines_per_request`, default 1000) with a single `TRUNCATED` line.
- Log file size cap (`guard.max_log_size`, default 100 MiB); skips writes with a warning until rotated.
- `guard_reload()` gated behind `guard.allow_runtime_reload` (default `0`).
- Startup warnings for uncovered sinks (`ffi.enable=true`, `imap`, `mailparse`).
- Optional separate allow-log file.
- Automatic rules reload when the rules or whitelist file mtime changes (checked in RINIT).
- Thread-safe rule access on ZTS builds.
- Optional WeCom (WeChat Work) webhook notifier with deduplication, batching, and rate-limit handling.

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
- Rules and whitelist file format
- Log format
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
6. Treat rules files and `policy.d` as trusted computing base (not writable by the PHP worker).

Known uncovered execution sinks include `mail()`, `mb_send_mail()`, `error_log()`, `imap_open()`, `FFI` (when `ffi.enable=true`), and `include`/`require` of attacker-controlled files. See the full documentation for details.

## Quick Start

### APT repository (recommended)

Official signed packages are available for Ubuntu 22.04 (`jammy`), 24.04 (`noble`), and 26.04 (`resolute`).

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

* `guard.c` – main C extension source
* `config.m4` – Autotools configuration
* `build.sh` – multi-version build script
* `tools/package.sh` – generates the Debian packages (`phpX.Y-guard`)
* `guard-notifier.py` – WeCom notifier daemon
* `notifier.env.example` – example environment file for the notifier
* `docs/` – detailed documentation in English, Polish, and Chinese
* `packaging/` – packaging templates (`guard.ini`, `rules.conf`, etc.)

## Support the project

If this plugin saves you time, you can support development:

- **GitHub Sponsors:** [github.com/sponsors/wieslawgolec](https://github.com/sponsors/wieslawgolec)
- **Buy Me a Coffee:** [buymeacoffee.com/wieslawgolec](https://buymeacoffee.com/wieslawgolec)

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for the full text.
