# Changelog

All notable changes to php-guard are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Extended rule and whitelist syntax with optional `field=pattern` conditions
  (ANDed). Supported fields: `file`, `backtrace_file`, `header`,
  `header.<Name>`, `user_agent`. Glob wildcards (`*`) and quoted values
  are supported. Classic two-token rules remain fully backward compatible.
- Quote-aware lexer for rule lines (supports spaces, escapes, and comments).
- Per-request HTTP header cache for efficient named-header matching.
- Load-time validation: unknown field names are a parse error.
- Tests covering the new field-matching behaviour
  (`tests/test_guard_list_fields.php`).

### Changed

- Default value of `guard.empty_rules_action` is now `block` (fail-closed).
  Previous default was `allow`.
- Request ID generation now prefers `/dev/urandom` (with fallback).

### Security

- Field conditions allow finer-grained rules (e.g. block `exec` only from
  upload directories, or whitelist based on a specific header) without
  weakening the overall model. `block_all` via directory policies remains
  the recommended bypass-resistant approach.

## [0.0.1-alpha] - 2026-12-25

### Added

- Initial public release.
- Hooks for `exec`, `system`, `shell_exec`, `passthru`, `proc_open`,
  `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, and `eval()`.
- Modes: `log`, `block_all`, `block_pattern`, `none`/`disabled`.
- Directory policy system (`guard.policy_dir`).
- `guard.empty_rules_action`, `guard.allow_runtime_reload`,
  `guard.max_log_lines_per_request`, `guard.max_log_size`.
- Automatic rules reload on mtime change.
- Startup warnings for uncovered sinks (`ffi`, `imap`, `mailparse`).
- Optional WeCom notifier.
- Signed APT packages for Ubuntu 22.04/24.04/26.04 (`phpX.Y-guard`).
- Documentation in English, Polish, and Chinese.

### Security

- Documented as a detection/friction layer, not a sandbox.
- Recommended posture: `block_all` directory policies + `disable_functions`
  + `empty_rules_action=block`.
