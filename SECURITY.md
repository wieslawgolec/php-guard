# php-guard — Security model

This document is the short, auditor-oriented version of what php-guard
does, what it explicitly does **not** do, where its trust boundaries
are, and how it degrades.  The user-facing documentation (English,
Polish, Chinese) lives in [`docs/`](docs/); the recommended posture is
in the [Security Model section of the README](README.md#security-model).

## What php-guard does

- Hooks 14 PHP functions (`exec`, `system`, `shell_exec`, `passthru`,
  `proc_open`, `popen`, `pcntl_exec`, `putenv`, `dl`, `assert`, `mail`,
  `mb_send_mail`, `error_log`, and `imap_open` when the imap extension
  is loaded) plus `eval()` (via the `zend_compile_string` hook) and
  include/require (a log-only `zend_compile_file` visibility hook,
  `guard.include_hook=1`).
- Evaluates rules (POSIX ERE on the stringified arguments + optional
  `field=glob` conditions) against every hooked call.
- Modes: `log` (classify, never block), `block_all` (block unless
  whitelisted — the only bypass-resistant mode), `block_pattern` (block
  when a rule matches, subject to `guard.empty_rules_action`), and
  `none`/`disabled` (bypass everything).
- For the process-execution functions, rules are additionally evaluated
  against a shell-normalized copy of the arguments (quotes stripped,
  `\x`/octal and `$'…'` ANSI-C escapes decoded, `${IFS}`/`$IFS`
  expanded, path globs expanded against the filesystem) so simple
  obfuscation (`c'a't`, `cat${IFS}`, `/b?n/c?t`) still hits plain
  rules.  When the command chain contains a decoder, encoded payloads are
  decoded as well — `base64`/`base32`/hex pipes (nested layers included),
  gzip/zlib blobs (`base64 -d | gunzip`, on builds with zlib), `rev`, and
  the string literals inside `python -c` / `perl -e` / `php -r`
  one-liners — so the decoded text, not only the ciphertext, is matched.

## What php-guard does NOT do

- **Not a sandbox.**  A blocked call is a PHP exception thrown before
  the original function runs, not a syscall interception.  Code that
  catches the exception and retries differently bypasses the block
  (this is documented by `tests/test_block_pattern_bypass.php`).
- **Regex matching is on the stringified arguments, not the executed
  command.**  Shell obfuscation is normalised only to the extent
  implemented in `guard_append_shell_normalized()` (guard.c); it is
  not a shell parser.  `block_all` does not depend on it.
- **`include`/`require` and `error_log()` hooks are visibility-only.**
  They never block, in any mode.
- Known uncovered sinks (warned about at startup where detectable):
  `FFI::cdef()` when `ffi.enable=true`, and anything reachable without
  going through a hooked function.  `imap_open()` (CVE-2018-19518 — the
  mailbox string reaches c-client and may invoke rsh/ssh) is hooked;
  its startup warning asks for rules to cover it.

## Trust boundaries

- `rules.conf`, `whitelist.conf` and `policy.d` files are **trusted
  input**.  They are loaded through a hardened path: `O_NOFOLLOW`,
  regular-file check, owner/group checks against
  `guard.policy_owner`/`guard.policy_group`, refusal of world-writable
  files, size caps.  The `guard.policy_dir` **directory** itself gets
  the same owner/group/world-writable checks and must not be inside
  `DOCUMENT_ROOT` (refused at load).
- `$_GET`/`$_POST`/`$_COOKIE` are **untrusted**.  The on-BLOCK
  request-variable capture (`guard.log_request_vars=1`) redacts keys
  matching the secret-word list to `***` and bounds the whole field
  with `guard.max_arg_length` (explicit `...[guard:TRUNCATED]` marker).
- HTTP headers and `User-Agent` are **attacker-controlled**: a
  whitelist entry keyed on `header=`/`header.<Name>=`/`user_agent=` is
  a full bypass by construction and is warned about at load time.
- `guard.allow_runtime_reload` defaults to `0` for a reason: a rule
  reload is a privileged operation gated behind that INI setting.

## Log integrity

- Log lines are pipe-separated; every variable field is escaped by
  `guard_escape()` (guard_log.c): `\n`, `\r`, `\t`, `\0`, `\\`, `|`,
  `<`, `>`, `?` plus **every remaining C0 control and DEL as `\xNN`** —
  ESC (`\x1b`) in particular is a terminal-injection vector for
  `tail -f`/`less`/`journalctl`.  Bytes `0x80`–`0xff` (non-UTF-8
  payload) pass through unchanged; treat the log as bytes, not UTF-8.
- Writes go through a cached fd with `flock()` + `fflush()` under the
  log lock, a 1-second rotation revalidation and a
  `guard.max_log_size` cap.

## Known limitations / degraded modes

- **`request_id` entropy fallback:** `getrandom(2)` and `/dev/urandom`
  both failing is essentially impossible on a healthy Linux host; if it
  happens the extension emits a one-shot `E_WARNING` and falls back to
  a weak (pid/address/time/`rand()`) mix.  Do not rely on `request_id`
  for security decisions — it exists for log correlation, fail2ban
  matching and notifier deduplication.
- **`block_pattern` is a best-effort denylist.**  Regex rules on
  stringified arguments are trivially bypassable; use `block_all` +
  whitelist for enforced policy (see the README posture).
- **`guard.mode=none` bypasses everything by design** — including all
  logging.  Directory policies can also set it (`guard.mode = none` in
  a `policy.d` file); treat who can write those files as who can turn
  the guard off for that path.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for
`wieslawgolec/php-guard` rather than a public issue.
