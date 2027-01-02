# Changelog

All notable changes to php-guard are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased 0.0.5-alpha]

### Added

- **`tools/test-rule.php` — friendly CLI front-end for the offline rule
  tester.**  Wraps the extension's own engine (`guard.test_rule`) in a
  fresh CLI process: `--func`, repeatable `--args`, `--rules`,
  `--whitelist`, `--file` (the calling file for `file=` conditions, via
  the new `guard.test_rule_file` INI), `--extension` and `--php`.  The
  wrapper skips the hardened ownership checks for its offline test run
  only (`guard.policy_owner/group=*`), detects a failed extension load
  with actionable guidance, and exits non-zero when any test run fails.
  PHP 7.0-compatible; the underlying `-r` payload is always a no-op
  statement (`1;`).

- **`guard.test_rule_file` INI** — optional file context for the offline
  rule tester: the value that rules with a `file=` condition are
  matched against (the file the tested call would be made from).  The
  tester report shows it; `tools/test-rule.php --file` maps onto it.

- **Starter rule packs in `examples/`** — curated, commented rulesets to
  deploy `block_pattern` from instead of a blank file:
  `wordpress.rules.conf` + `wordpress.whitelist.conf` (block execution
  from the uploads tree, network/staging tooling and webshell staples;
  allow `wp_mail()` and core paths), `laravel-symfony.rules.conf` +
  `laravel-symfony.whitelist.conf` (no shell from web-reached app
  paths; `artisan` / `bin/console` allowed via `file=` conditions), and
  `paranoid-read-only.rules.conf` (every sink blocked plus
  defence-in-depth patterns — network tools, interpreters, `/dev/tcp`,
  encoders, persistence).  The functional suite loads every pack on
  every PHP version of the matrix and fails on any load-time warning
  (bad regex, unknown field, stray token).

- **PCRE2 (JIT) rule matching, auto-detected at configure time.**  When
  `pcre2.h` and `libpcre2-8` are present (`--enable-guard-pcre2`,
  default auto-detect), rules compile through `pcre2_compile()` +
  `pcre2_jit_compile()` instead of POSIX `regcomp()`/`regexec()`.  PHP
  7.3+ already links the same shared libpcre2 on distro builds, so the
  JIT matcher usually beats glibc's `regexec()` with **zero extra
  library pages**; `pcre2_match()` additionally enforces match limits
  (catastrophic-backtracking protection POSIX never had).  Without the
  header/library, or with `--disable-guard-pcre2`, the untouched POSIX
  ERE path compiles — same grammar, same behaviour — and
  `php -i`/`phpinfo()` now shows the active engine (plus the loaded
  policy sizes) in a new php-guard section.  Note for the
  `PHP_ARG_ENABLE` flag: the feature is registered as a non-extension
  option so `--disable-guard-pcre2` works in phpize builds.

- **Structured JSON log lines (`guard.log_format=json`).**  One JSON
  object per line with the same fields the text format carries, typed:
  `ts`, `pid`, `request_id`, `ip`, `host`, `uri`, `method`,
  `user_agent`, `func`, `args`, `file`, `line`, `action`, `rule`,
  `backtrace`, `request_vars`, `referer` — numbers as numbers, absent
  request fields (CLI runs, missing headers) as `null`, every line with
  the identical key set for stable downstream schemas.  Built for log
  shippers (Filebeat/Vector/fluent-bit) and SIEM pipelines that prefer
  structured records over splitting on `" | "`.  The line is assembled
  in the same single `smart_str` buffer the text `fprintf` consumes, so
  the per-event cost is unchanged; `text` (default) keeps the historic
  byte layout, and the syslog channel is unaffected.  The notifier
  daemon parses both formats.

- **`guard.include_filter` — prefix/wrapper prefilter for the
  include/require visibility hook (performance).**  Framework
  applications include hundreds of files per request; with the filter
  set (e.g. `guard.include_filter=/tmp/,/dev/shm,php://,://`), every
  path that does not start with one of the configured prefixes — or,
  for the special `://` entry, contain a stream wrapper marker — skips
  the indicator scan, the include-rule evaluation and the log write
  entirely: a handful of `strncmp` calls instead of the full hook
  body.  Empty (default) keeps the previous behaviour; the filter only
  narrows what gets *logged* and never blocks.

- **Shell normalization expands wildcard globs and decodes inline
  base64 payloads (cold path only).**  The normalizer that already
  defeats quote/`${IFS}`/ANSI-C obfuscation for the process-execution
  functions now, inside the same single pass: expands wildcard globs in
  absolute path words against the filesystem the way the executing
  shell would (`/b?n/c?t` → `/bin/cat`, multiple matches space-joined
  in lexical order like the shell's sorted pathname expansion — byte
  order, so the result is deterministic across filesystems and locales,
  unlike raw readdir order —, bounded scans), and decodes base64-shaped
  tokens when the command
  pipes through a base64 decoder (`echo <b64>|base64 -d|sh` — the
  printable payload is appended to the normalized copy so rules match
  what actually runs).  Both only ever ADD match candidates
  (fail-safe: more blocking, never less) and cost microseconds on a
  path that is already paying `fork`/`execve`.  Inputs without globs
  and base64 normalize byte-identically to before; covered by the new
  `tests/test_shell_normalize.php` (also a regression guard for the
  quote/`${IFS}`/ANSI-C behaviour).

- **Offline rule tester (`guard.test_rule`, CLI/phpdbg only).**  Set to
  `<function> <args>`, guard prints at request startup which loaded
  rules and whitelist entries match the sample call (raw **and**
  shell-normalized) and the verdict each operating mode would produce,
  then forces `guard.mode=none` for the remainder of the request — a
  dry run for staging `block_pattern` rollouts without gambling the
  ruleset.  Refused with a startup warning on web SAPIs, so a stray
  `php.ini` entry can never disable guard on a production pool.
  Exercised by the functional suite (glob and whitelist verdicts).

- **Notifier daemon: Slack, Discord and generic JSON webhooks alongside
  WeCom.**  Each channel (BLOCK/ALLOW/LOG) can carry any combination of
  `WECOM_URL_*`, `SLACK_URL_*`, `DISCORD_URL_*` and `WEBHOOK_URL_*`
  destinations; an event goes to every configured destination of its
  channel and one BLOCK URL of any provider is required.  Per-provider
  payloads (WeCom markdown / Slack `text` / Discord `content` / generic
  `{"text": …}`), per-provider content limits (Discord 2000, Slack 3000
  bytes), HTTP `429` handling with `Retry-After` (capped at 60 s), and
  a default webhook host allow-list covering all built-in providers.
  Existing WeCom-only configs behave exactly as before.  The notifier
  also parses `guard.log_format=json` lines.  Adding formatters costs
  the PHP request nothing — the daemon tails the log asynchronously.

- **`guard.incoming_request_id_header` — proxy/APM correlation.**  Set
  to an HTTP header name (e.g. `X-Request-ID`) and the header's value
  becomes the `request_id` of every guard log line of the request, so a
  BLOCK event carries the exact correlation key the reverse proxy, CDN
  or APM already recorded.  The value is used verbatim only when it is
  printable ASCII free of log-line separators and at most 128 bytes;
  anything else falls back to the generated id.  `PHP_INI_SYSTEM`,
  off by default.

- **Buffered LOG writes (`guard.log_buffer`, `guard.log_buffer_size`) —
  opt-in, off by default.**  When enabled, LOG lines are appended to a
  request-scoped buffer — no mutex, no `flock`, no `fflush` per event —
  and written with a single `fwrite` at request end, before the next
  synchronous (BLOCK/ALLOW) line, or when the 64 KiB cap is reached.
  The file stays in chronological order; BLOCK evidence is never
  buffered, so a crash or `kill` cannot lose it.  Off by default
  because the default mode is `log`: an audit row must reach the file
  when the event happens and survive a request that is killed without
  a shutdown (PHP-FPM's `request_terminate_timeout` sends SIGTERM), so
  `guard.log_buffer=0` keeps the historic per-line writes; enable it
  for LOG floods.  The text line builder was unified with the JSON
  builder into one `smart_str` (byte-identical output), so both formats
  share the same write path.  Covered by `tests/test_log_buffer.php`
  (buffered-until-request-end, flush cap, ordering before a
  synchronous line, rotation at flush, JSON lines).

- **`guard.reload_interval` — opt-in throttle of the per-request reload
  check (default `0` = historic behaviour).**  Every `RINIT` compares
  the `mtime` of the rules and whitelist files (two `stat()` calls) and,
  when `guard.policy_dir` is configured, resolves the script path with
  `realpath()` for the directory-policy lookup.  With
  `guard.reload_interval=N` (seconds) each worker performs both at most
  once per N seconds — the policy paths through a small per-script-path
  cache that is dropped at most once per interval — so a request that
  triggers no hooked function runs an `RINIT` without a single guard
  syscall (verified with `strace` on a worker serving 20 requests: 20
  `stat()` + 20 `realpath()` with the default, one of each with
  `reload_interval=60`).  The trade-off is latency — a rules change is
  active within N seconds instead of at the next request — and
  `guard_reload()` is never delayed.  Invalid (negative, fractional or
  non-numeric) values fall back to `0` with a startup warning.
- **Shell normalization follows chained and in-memory decoders (cold
  path only).**  The decoder pass of the shell normalizer (`block_pattern`
  mode, process-execution functions) used to recognize a single shape —
  a base64 token next to `base64 -d`.  It now starts whenever the command
  chain contains a decoder and keeps unwrapping nested layers (up to
  three deep): `base64 -d` (also `openssl enc -d -base64` /
  `openssl base64 -d`, `base64 -di`), `base32 -d`, `xxd -r -p` (hex), a
  gzip/zlib blob behind `base64 -d | gunzip` / `zcat` (inflated in
  process when the build found zlib — `--enable-guard-zlib`,
  auto-detected, `php -i` shows `Payload inflate`), `rev` (the reversed
  command is offered as an extra match candidate), and the payload
  hidden inside interpreter one-liners — `python -c`, `perl -e`,
  `php -r`, `ruby -e`, `node -e` — whose string literals are scanned for
  embedded base64/base64url and hex runs.  The pass never executes
  anything, is bounded in every dimension (4 tokens and 8 embedded runs
  per text, depth 3, 8 KiB of inflate output per blob, 32 KiB of
  appended payload per call) and only ever adds match candidates; a
  command without a decoder is normalized exactly as before.  Without
  zlib, compressed blobs stay encoded (bzip2/xz/zstd/lz4 streams cannot
  be followed on any build).  Like the PCRE2 engine, the build links the shared `libz` that every
  Debian/Ubuntu PHP binary already depends on (`php*-cli` → `zlib1g`),
  so the packages need no new dependency.
- **`pcntl_fork()` child no longer duplicates buffered LOG rows.**
  With `guard.log_buffer=1`, a child forked mid-request inherited a copy
  of the parent's LOG buffer and flushed it again at its own shutdown,
  so every LOG row logged before the fork appeared twice.  `pcntl_fork()`
  is now hooked transparently (no rule evaluation, no log line): in the
  child the inherited buffer is discarded immediately; the parent writes
  the pre-fork rows once, and both processes log their own post-fork
  lines.  Without `guard.log_buffer=1` the hook is a plain pass-through.

- **Notifier log-rotation signal.**  The daemon installs a `SIGUSR1`
  handler that re-expands the `PHPGUARD_LOG` spec immediately (normally
  every 30 s for wildcard entries): newly created files are tailed at
  once, removed ones pruned.  Healthy tails are not restarted —
  `tail -F` already follows rename/create rotation by name, so no
  events are lost mid-rotation.  The shipped systemd unit gains
  `ExecReload=/bin/kill -USR1 $MAINPID`, so a logrotate `postrotate`
  hook can simply `systemctl reload php<ver>-guard-webhook-notifier`.

- **PECL / PIE packaging (`package.xml`, `composer.json`).**  The
  extension can now be installed with `pecl install guard` / pickle, or
  with PIE (`composer require wieslawgolec/php-guard --binary`), using
  the same `config.m4` and the same configure flags as a source build;
  the source package built by `tools/package.sh --source` carries both
  manifests.

- **README refactoring with sample log output.**  New table of
  contents, a "Sample log output" section showing real text-format and
  JSON-format BLOCK lines (including the redaction shapes and the
  trailing tab fields), a configuration quick-reference table, the
  offline rule tester in the rule-grammar section, PECL/PIE
  installation instructions, and documentation for every new feature.
  The English documentation gains the new directives, the JSON log
  format section, the extended shell-normalization description and the
  multi-provider notifier reference.

### Changed

- `guard-notifier.py`: the WeCom send path was generalized into a
  provider table (`send_webhook`); `send_wecom()` remains as a
  compatibility alias.  `--check`/`--test` iterate all configured
  destinations of all providers.  Configuration error messages and the
  `test_all_ok` notice are provider-neutral now (translated in all
  three languages).

- **The notifier systemd unit is renamed** from
  `php<ver>-guard-notifier.service` (WeCom-only era) to
  `php<ver>-guard-webhook-notifier.service`, with a provider-neutral
  description (`php<ver>-guard Webhook Notifier`).  An operator
  upgrading from <= 0.0.4-alpha keeps the old unit installed and
  possibly enabled/running, so the rename is migrated, not just
  shipped: both the deb `postinst` (package upgrade) and
  `install-notifier.sh` (manual re-install) now detect the legacy
  unit, record its enabled/running state, stop/disable and remove it,
  install the renamed unit, and restore the same activation state —
  the two units can never coexist or fight over the same
  `/etc/php-guard/<ver>/` script and `notifier.env`.  Unconfigured
  (installed-disabled) legacy units are migrated the same way.
  `install-notifier.sh remove` also cleans up a leftover legacy unit.
  The `--check`/`--test` service-name hints (`SERVICE_NAME`) and the
  documentation (EN/PL/ZH, README, APT-INSTALL) use the new name.

- **Lazy `request_id`.**  The id is no longer generated in `RINIT`:
  the log writer builds it on the first logged event of the request
  (`guard_ensure_request_id()`), so a request that never triggers a
  hooked function pays no `getrandom()` draw, no `clock_gettime()` and
  no formatting.  `$_SERVER` request context was already resolved
  lazily per logged event; together, a clean HTTP request now costs
  guard exactly nothing.

- **README restructured as an onboarding guide.**  Badges, a 30-second
  quick start (install → verify with `php -m | grep guard` → first
  block → offline test), a "What it looks like" section with real LOG /
  BLOCK / JSON sample lines (including the ERE-shape redaction and the
  backtrace field), a core-modes comparison table, six themed
  highlights linking into the documentation, the Ubuntu 20.04 caveats
  collapsed into a `<details>` block, and pointers to the tester
  wrapper and the `examples/` packs.  The full feature catalogue and
  configuration reference stay in the documentation.

### Fixed

- **Rules were loaded twice at every process start.**  `MINIT` loaded
  the rules and whitelist but never recorded the files' `mtime`, so the
  first `RINIT` saw an "unknown" `mtime` and loaded both files again —
  every rule warning (`failed to compile regex`, unknown field, …) was
  printed twice on each CLI start, once as "PHP Startup" and once as
  "PHP Request Startup".  Every load path now records the `mtime` of
  both files (before reading them, so a change racing the load is seen
  again by the next check — the fail-safe direction), and the first
  request of a worker no longer re-reads a rules file it has just
  parsed.
- **`pcntl_fork()` duplicated buffered LOG rows** (see Added): the
  child's inherited copy of the request's LOG buffer is discarded right
  after the fork.
- **Functional suite: the offline rule-tester checks failed on PHP
  7.0–7.4 with exit code 254.**  Stock PHP 7 CLI exits 254 when the
  `-r` code fails to compile (`zend_eval_string_ex()` FAILURE), and an
  empty `-r` payload always compiles to a NULL op-array on those
  versions (PHP 8's CLI ignores the eval result and exits 0 either
  way).  The tester checks now use a no-op payload (`-r '1;'`), and the
  wrapper does the same; the suite's exit-0 assertions therefore cover
  this on every PHP version.  Verified on a real PHP 7.4.33 build:
  `php -r ''` → 254, `php -r '1;'` → 0.

- `tests/test_log_format_json.php` skips (instead of failing) when
  ext/json is unavailable — minimal `--disable-all` PHP builds (like
  the project's own Ubuntu 20.04 source-built rows) cannot run the
  assertions; the extension's JSON writer itself needs nothing.

### Testing

- New functional tests: `tests/test_log_format_json.php` (JSON line
  schema, typing, escaping, null fields; skips without ext/json),
  `tests/test_include_filter.php` (prefilter passes /tmp and wrappers,
  skips non-matching paths even when an include rule would match),
  `tests/test_shell_normalize.php` (glob expansion, multi-match
  expansion, no-match literal, base64 decode with and without decoder,
  plus regression guards for quote/`${IFS}`/ANSI-C normalization —
  extended with the decoder chains: double base64, `xxd -r -p`,
  `rev`, `php -r` / `python -c` / `perl -e` one-liners, `base32 -d`,
  `openssl enc -d -base64`, `base64 -d | gunzip` (inflated on zlib
  builds, an explicit SKIP on builds without zlib) and the
  without-decoder negatives), new `tests/test_reload_interval.php`
  (default `0`; a rules change is not seen before
  `guard.reload_interval` elapses and is seen after it; the default
  sees it on the next request; `guard_reload()` is immediate despite
  a 3600 s interval — driven through built-in-server children so
  several requests share one process), and a `pcntl_fork()` scenario
  in `tests/test_log_buffer.php` (pre-fork LOG rows written exactly
  once; skips without ext/pcntl), and
  bash-level checks in `tests/functional-suite.sh` for the rule tester
  (glob + whitelist verdicts), the `tools/test-rule.php` wrapper
  (rules/whitelist/file passthrough, normalization, verdict) and the
  `examples/` packs (zero load warnings).  The suite runs them with the
  PCRE2 build; the POSIX fallback build passes the same suite.
- Verified on real builds of PHP 8.3 (NTS, PCRE2 and POSIX engines) and
  PHP 7.4.33 (NTS, PCRE2), including a direct reproduction of the
  PHP 7 `-r ''` exit-254 behaviour with and without the extension.
- The reload throttle, the decoder chains and the fork fix were
  verified on real builds of **PHP 7.0.33, 8.0.30 and 8.4.29** (NTS,
  PCRE2 + zlib) — full functional suite green on each except the
  sandbox's root-only `POL`/`OWNW` groups (and, on the 8.4 sandbox
  runs, the known `php -S` header-timing flake of `FIELDS`, which
  passes standalone and flakes identically on the unmodified baseline)
  — plus a ZTS build of PHP 8.0 and a `--disable-guard-zlib` build (the
  compressed-payload scenario takes its documented SKIP path).  The zero-syscall `RINIT`
  claim was measured with `strace` on a built-in-server worker.
- `tests/test_notifier_unit.py`: new `TestJsonLogFormat` and
  `TestWebhookProviders` test classes (26 tests total, up from 14).

## [0.0.4-alpha]

### Added

- **Warning when the syslog channel cannot deliver.**  `openlog()` and
  `syslog()` never report failures — with `guard.log_channel=syslog|both`
  and no syslog daemon listening on `/dev/log`, every BLOCK event was
  silently dropped.  The first syslog emit now probes the daemon socket
  once and emits a one-shot `E_WARNING` ("no syslog daemon is listening
  on /dev/log; syslog events will be dropped") so the misconfiguration
  surfaces in the PHP error log instead of disappearing.

- **Secret-value redaction shows an ERE shape instead of `***`, and
  covers `putenv()`.**  Redacted request-variable values now render as
  a paste-able POSIX ERE fragment describing the value — `[a-z0-9]{7}`
  for lowercase alnum, `[0-9a-f]{32}` for hex tokens, a three-segment
  shape for JWTs, `[A-Za-z0-9_-]{N}` for base64url-style tokens and a
  bracket expression listing the observed special characters otherwise
  (`[A-Za-z0-9@!]{8}`) — so a whitelist rule can be written straight
  from a BLOCK line.  The secret-word list grows by `session`,
  `sessid`, `csrf`, `key` and `jwt` (and `preload`, for the
  `LD_PRELOAD` chain the documentation keeps calling out).  New
  `guard.redact_putenv` INI flag (default on) applies the same
  redaction to `putenv()` arguments: `SECRET=abc123` logs as
  `SECRET=[A-Za-z0-9]{6}`, matching still sees the raw argument, and
  `guard.redact_putenv=0` logs values verbatim.  The notifier leaves
  already-shaped values alone instead of re-masking them to `***`.
  Covered by `tests/test_request_vars.php` (updated expectations) and
  the new `tests/test_putenv_redact.php` (CI runs it both with the
  default and with `guard.redact_putenv=0`).

- **`imap_open()` is now hooked.**  The README listed it as an uncovered
  execution sink: the mailbox argument reaches c-client, which passes it
  to `rsh`/`ssh` (CVE-2018-19518), so `IMAP_OPEN($mailbox, ...)` with a
  crafted mailbox can execute commands.  The hook is the standard
  `guard_hook_generic` path — rules match the stringified arguments
  (e.g. `imap_open\s+\{.*rsh=` or a plain `imap_open\s+\{` deny rule).
  The slot installs at MINIT when the imap extension is already loaded
  and is retried per-request otherwise (the same mechanism as
  `mb_send_mail`, now generalized to every hook slot).  The startup
  warning when the imap extension is present now asks for rules to cover
  the surface instead of calling it uncovered.

- **Ubuntu 20.04 (focal) support: tests and packages for every PHP
  version, with PHP built from source.** Nothing publishes PHP for
  focal anymore — GitHub's `ubuntu-20.04` hosted runner image was
  retired in 2025, `setup-php` dropped focal in v2.33.0, and the
  ondrej/sury apt archives stopped publishing for focal in June 2025 —
  so the focal CI rows run in `ubuntu:20.04` containers and build the
  PHP themselves.  New `tools/build-php-source.sh`:
  - resolves the latest patch release of each branch (7.0–8.6) from
    php.net's release JSON, downloads the tarball and verifies its
    sha256; PHP 8.7 comes from a git clone of master, bootstrapping
    what a raw checkout needs but a release tarball ships (autoconf
    ≥ 2.71 and re2c ≥ 1.0.3 are built from source into the prefix when
    the system versions are too old — focal's autoconf 2.69 is, while
    its re2c 1.3 suffices, so the focal rows apt-install it — and a
    host PHP ≥ 8.1 for `gen_stub.php` is built with the script itself
    when none is present, re-invoked through bash since the script is
    not executable);
  - installs into `/usr/local/php/<X.Y>[-zts]` and overrides the
    extension directory to the Debian layout —
    `/usr/lib/php/<ZEND_MODULE_API_NO>` (NTS) or `.../<ABI>-zts`
    (ZTS), the ABI read from the extracted `Zend/zend_modules.h` — so
    the produced `phpX.Y-guard` packages put `guard.so` exactly where
    the 22.04/24.04/26.04 packages do, and where focal users' own
    source builds (and Ubuntu's archive `php7.4`) look for it.  The
    ZTS flag is picked per branch from `./configure --help`
    (`--enable-maintainer-zts` for 7.x, `--enable-zts` for 8.0+), as is
    `--without-pear`;
  - leaves the source-built toolchain reusable: the focal CI rows put
    the prefix's `deps/` autoconf (2.72) on PATH for the steps after the
    build, because PHP 8.7's `phpize` template requires autoconf ≥ 2.71
    to build `guard.so` and focal's 2.69 is too old for that too;
  - installs `php.ini-production` as the active ini — a source build
    without one displays errors on stdout, which leaks guard's
    "cannot open log file" warning (the unwritable `/var/log` default)
    into `php -S` responses and corrupts header-matching test bodies;
    every distro PHP has an ini, now the source build does too;
  - is idempotent and self-validating: a prefix holding the requested
    version/threading/extension-dir/ini is reused untouched (how the CI
    restores an `actions/cache`d build), and the build aborts unless
    `php-config` reports the expected directory, `PHP_ZTS` matches,
    and `posix`/`pcntl` — the extensions the suite exercises — are in
    the build.  The rules-file `getline()` loop is reached during a
    valgrind-covered reload as before.
  `tests/php-source-helper.sh` checks all of this offline with stubbed
  curl/git/make/php (argument validation, the idempotence gate, JSON
  lookup, sha256-mismatch abort, per-branch flag assembly, the
  EXTENSION_DIR override, the 8.7 toolchain checks and fallbacks).
  `test.yml` gains a `test-focal` job — the full 7.0–8.7 × NTS/ZTS
  matrix in `ubuntu:20.04` containers on focal's own gcc 9.3 /
  glibc 2.31; `release-packages.yml` gains a `build-debs-focal` job
  producing the `+ubuntu20.04` debs for every PHP version (same
  `--source` build, `check-deb.sh` verification and tarball-rebuild
  check as the hosted rows; artifacts merge into the release upload
  automatically).  The hosted rows' "Install build dependencies" step
  — restored unguarded a few commits ago — ran `apt-get` without
  `sudo` and could never pass on a hosted runner; it now runs under
  `sudo` and installs only what `tools/package.sh` actually needs
  (`build-essential`, `ca-certificates`), while the unsudo'd variant
  lives in the container rows where it was always meant to run.
  Docs updated everywhere the release list appears: README,
  APT-INSTALL (new "Ubuntu 20.04 specifics" section), and the
  English/Polish/Chinese documentation.
- **The functional suite and the valgrind check became scripts.** The
  ~370-line inline test blocks in `test.yml` (syntax check + smoke +
  all functional tests, and the valgrind memory check) are extracted
  verbatim into `tests/functional-suite.sh` and `tests/memory-check.sh`
  — one suite, called by every environment (hosted runner, focal
  container, and `make test`-style local runs), so the Ubuntu 20.04
  rows execute *exactly* the same code as the hosted rows instead of
  a drifting copy.  The suite takes the path of the built `guard.so`,
  picks `php` from `PATH`, and only uses `sudo` when unprivileged
  (container rows run as root).  Extracting it surfaced two latent
  races in the surrounding logic, both fixed in the new scripts: a
  `php -m | grep -qx` SIGPIPE flake under `set -o pipefail` (the
  module list is now captured first), and the `tests/*.php` tests that
  never truncate their own log files — visible only when the suite
  runs twice on one machine (CI always starts with a fresh `/tmp`).
- **guard.c split into modules** (internal refactor, no behaviour change):
  `guard.c` keeps the module entry, INI table, hooks, `guard_check_block()`
  and request-id generation; `guard_log.c` holds escaping and the log
  file/syslog writer; `guard_policy.c` the hardened file opens, INI parsing
  and per-directory policies; `guard_rules.c` the rule grammar, loading,
  indexing and matching. Shared types, globals and prototypes live in
  `guard_internal.h` plus one header per module. `config.m4`, `build.sh`
  and `tools/package.sh` build/copy the new sources.
- **ZTS coverage in CI.** The test matrix gains ZTS rows.
  setup-php's `phpts` env flag (`phpts: ts`) selects its
  prebuilt thread-safe build (the action.yml has no such *input* — a
  `zts:` input is silently ignored with a warning — the flag must be set
  via `env`), and those rows run the whole suite against the threaded
  SAPI; a post-build `PHP_ZTS` assertion keeps the rows honest. The
  "Install build dependencies (container rows)" step, whose `if:`
  referenced a nonexistent `matrix.container` and could never run, is
  superseded by the focal container rows described above (the hosted
  rows keep a plain sudo'd dependency install).
- **Request-id and log-sanitization hardening.**  The `request_id`
  fallback (only reachable when `getrandom(2)` *and* `/dev/urandom` both
  fail) no longer derives from `time() ^ rand()` — `rand()` is seeded
  with 1 by default on glibc and is trivially guessable.  It now mixes
  the pid, a stack address (ASLR) and both `rand()` draws, and emits a
  one-shot `E_WARNING` so the operator sees the process is degraded.
  `guard_escape()` now escapes every C0 control and DEL as `\xNN` (ESC
  `\x1b` was a terminal-injection vector for `tail -f`/`less`/
  `journalctl`), reads its input as `unsigned char`, and the
  request-variable capture on BLOCK lines passes the exact
  `zend_string` length to the escaper — previously `strlen()` silently
  dropped everything after the first embedded NUL of a captured value
  (`guard_cap_args()` reports the truncated length through a new
  `out_len` parameter, so capped copies keep the same guarantee).
- **clang-format enforced by a pre-commit hook.**  `.clang-format`
  (tuned to the existing style: 4-space indent, one-line short ifs and
  case labels, no line re-wrapping) plus `.githooks/pre-commit`, which
  formats the **changed lines** of the staged `.c`/`.h` files
  (`clang-format --lines=` against the `git diff -U0` hunks) and
  re-stages them on every commit once enabled with `make hooks` —
  untouched code is never reformatted, so the legacy style survives
  until a line is actually edited.  The hook reads staged content only
  — unstaged work is never pulled into the commit — and warns instead
  of failing when `clang-format` is not installed
  (`GUARD_STRICT_FORMAT=1` to fail).  The mixed-indentation block in
  `guard_load_dir_policies()` (3-space indent, trailing whitespace) is
  normalised.
- **Security model and rule grammar documented.**  `SECURITY.md` now
  spells out what the extension hooks, what it explicitly does not do
  (not a sandbox; matching runs on stringified arguments), its trust
  boundaries (rules/whitelist/policy files vs. attacker-controlled
  headers and superglobals) and its degraded modes (`request_id`
  entropy fallback, `block_pattern` bypassability).  The README gains a
  rule-grammar section for `rules.conf`/`whitelist.conf`, and the
  contradictory comment above `guard_header_display_name()` is fixed
  (the function emits all-lowercase names, not the display form).
- **`config.m4` verifies its platform requirements.**  The extension
  uses `pthread_mutex_t` unconditionally (the log-write lock is not
  ZTS-only) and Linux-specific entropy sources, but configure only
  listed the source files.  It now requires `pthread.h` and a working
  `pthread_mutex_lock` (checked in libc first, `-lpthread` added only
  when needed — glibc ≥ 2.34 ships pthreads in libc), probes
  `sys/random.h`/`sys/syscall.h` and warns at configure time when the
  `getrandom(2)` path cannot be compiled, before the build fails or the
  runtime silently falls back to `/dev/urandom`.
- **The policy directory itself is now owner/mode-checked.**
  `guard_open_policy_dir()` previously verified only that the path was a
  directory — the files inside got `O_NOFOLLOW` + owner/group +
  world-writable checks, but a world-writable (or foreign-owned)
  `guard.policy_dir` on a shared host allowed files to be swapped
  between the readdir and the openat() passes.  The directory open now
  applies the same checks (`policy_owner`/`policy_group` + refusal of
  world-writable directories), for both the enumeration pass and the
  openat() pass; a missing directory stays a silent no-op.
- **Directory policies accept `guard.mode=none` / `disabled`.**  The
  INI handler (`OnUpdateMode`) always accepted the two spellings, but
  `guard_mode_from_string()` — used by the `policy.d` drop-in parser —
  did not, so a directory policy could not express "off" and was
  rejected with a warning.  Both paths now share the same vocabulary
  (the handler delegates to the shared parser; failure behaviour is
  unchanged: invalid values fail closed to `block_all`).
- **Tokenizer reports over-long rule lines properly.**  The
  `nt > GUARD_MAX_RULE_TOKENS` branch in `guard_load_file()` was
  unreachable (the tokenizer caps its return value) and its "excess
  conditions rejected" warning could never fire.  The tokenizer now
  returns `-3` for a line with more than `GUARD_MAX_RULE_TOKENS` tokens
  and the loader emits an accurate "rule ignored" diagnostic instead.
- **Remaining cross-thread statics follow the atomic discipline.**
  `guard_include_rules_present` (written on rule reload under the rule
  mutex, read unlocked by the include/require visibility hook) is now an
  `atomic_int` like `guard_need_headers`/`guard_need_bt_file` beside it,
  and the syslog channel's one-shot `openlog()` flag uses
  `atomic_exchange()` so concurrent first BLOCK events under ZTS no
  longer race on a plain `zend_bool`.
- **Per-function rule hash no longer disabled by one wildcard rule.**  A
  single `* <pattern>` line in `rules.conf` used to make
  `guard_build_hash()` abandon the index and fall the whole ruleset back
  to linear scanning.  Wildcard-function rules are now collected into a
  small side list that `guard_scan_rules()` walks after the hash lookup
  (fail-safe order preserved: a blocking rule still wins over
  `action=log`, and a blocking named rule short-circuits the wildcard
  pass).  Also: `guard_check_block()` checks `guard.mode=none` before
  the string pre-set that allocated on every call, and
  `guard_resolve_owner()`/`guard_resolve_group()` memoize their
  `getpwnam()`/`getgrnam()` result per spec string so a rules reload
  resolves the owner/group twice instead of four times.
- **The WeCom notifier now reports the php-guard version everywhere it
  speaks** — in every notice header, `--check`, `--test` and the daemon's
  startup line.  The version is templated from `guard.c`'s
  `GUARD_VERSION` define at package build time (`@GUARD_VERSION@` in
  `guard-notifier.py`), so the notifier and the extension always carry the
  same version string; a copy run from a checkout reports `(dev)`.
  `tests/check-deb.sh` asserts the substitution on every build.
- **Per-channel function filters for the notifier.**
  `LOG_FUNC_FILTER` / `BLOCK_FUNC_FILTER` (comma lists) are the
  counterparts of the existing `ALLOW_FUNC_FILTER` for the LOG and BLOCK
  channels.  Entries the extension does not hook are ignored, and a
  filter with zero valid entries degrades to "all functions" — the
  filters can narrow a channel but never silence it.  `--check` reports
  the effective filters and calls out ignored entries.
- **Hit classification for log-only traffic.**  In `mode=log` the rule
  field of every LOG line (hooked functions, `eval()`, `error_log()`)
  now records why the call passed: `(whitelist)` when whitelist.conf
  matched, the matched rule pattern (including rules that would block in
  `block_pattern` mode) when a rule applied, or empty when nothing
  matched.  The notifier can therefore filter LOG notices by hit type via
  `LOG_HIT_FILTER` (`whitelist` / `blacklist` / `none`; empty or invalid
  = all hits, same fail-safe parsing as the function filters).  Covered
  by `tests/test_log_hit_classification.php` (extension) and
  `tests/test_notifier_unit.py` (notifier parsing/filtering, new CI step).

### Fixed

- Package upgrades no longer overwrite operator-edited configuration. The
  deb built by `tools/package.sh` shipped `guard.ini`, `rules.conf`,
  `whitelist.conf`, the logrotate snippet and the fail2ban filter as plain
  payload files, so every upgrade silently replaced them with the packaged
  defaults. They are now registered in `DEBIAN/conffiles` (with a generated
  `DEBIAN/md5sums`): unchanged files still update in place, while locally
  modified files get dpkg's standard four-option prompt — keep your version
  (the default), install the maintainer's version, show the diff, or open a
  shell. Upgrades run without a terminal keep the operator's file and save
  the new default as `<file>.dpkg-dist`. The first upgrade from earlier,
  pre-conffile packages is safe as well: dpkg treats the existing files as
  operator data and keeps them. `tests/check-deb.sh` now asserts the
  conffiles and md5sums control files on every build.

## [0.0.3-alpha]

### Fixed

- Directory policies no longer leak their `guard.mode` /
  `guard.allow_log_file` override into later requests served by the same
  worker process. `RINIT` now restores the php.ini base values before
  the policy is re-applied; previously a `block_all` (or `log`) policy
  for one path bled into every following request — fail-open whenever
  the leaked mode was weaker than the base mode. Regression test
  `tests/test_policy_mode_reset.php` covers two sequential requests in
  one `php -S` process.
- `proc_open()` / `pcntl_exec()` environment maps are visible to rules:
  string keys of array arguments now render as `key=value`
  (`[LD_PRELOAD=/tmp/x.so]`), previously only the values were shown, so
  the variable name lived in the key and the shipped
  `LD_PRELOAD|LD_LIBRARY_PATH|…=` rule could never match. The shipped
  rule set now also matches the rendered `[LD_PRELOAD=` form.
- `$_SERVER`-derived log fields (referer and friends) also resolve from
  the global symbol table, so CLI runs and scripts that rebuild
  `$_SERVER` see the same values as web SAPIs.
- The shipped notifier sample config and the documentation pointed
  `PHPGUARD_LOG` at `/var/log/php-guard.log`, but the extension's default
  log file is per PHP version (`/var/log/php<version>-guard.log`) — a
  notifier configured from the sample would have tailed a file nothing
  writes to. The sample config is now templated with the package's PHP
  version at build time.

### Added

- **Ubuntu systemd service for the WeCom notifier, opt-in.** The deb
  packages ship the notifier material under `/usr/share/php-guard/<ver>/`
  (`guard-notifier.py`, the templated `notifier.env.example`, a rendered
  `php<ver>-guard-notifier.service` unit and `install-notifier.sh`) —
  plain `apt install php<ver>-guard` places nothing notifier-related into
  `/etc` and enables nothing. Running
  `sudo /usr/share/php-guard/<ver>/install-notifier.sh` installs the
  script and a sample `/etc/php-guard/<ver>/notifier.env` (mode 0600,
  never overwritten on re-install) plus the unit
  `/etc/systemd/system/php<ver>-guard-notifier.service` **disabled**, then
  prints the test / enable / start / stop / restart commands. Package
  upgrades refresh an already-installed notifier (script + unit only —
  the operator's `notifier.env` is never touched; a running service is
  `try-restart`ed once) and a fresh install gets a hint pointing at the
  installer. `install-notifier.sh remove` reverts it (the configuration
  file is kept). Covered by `tests/check-deb.sh` payload assertions and a
  new CI job that renders the payload, verifies the unit with
  `systemd-analyze`, installs it, proves an unconfigured start does not
  restart-loop and exercises install/re-install/remove.
- **Notifier `--test` and `--check` modes** (`guard-notifier.py
  --test`, `--check`, `--env-file FILE`). `--test` sends one test
  message to every configured webhook URL and reports per-URL results
  (exit 0 only when all answer `errcode=0`), so the operator can verify
  the configured URLs work before enabling the service; `--check`
  validates the configuration offline (exit 0 ready / 1 not configured)
  and prints a report. `--env-file` loads a configuration from an
  explicit path; when run as a script the notifier always loads
  `notifier.env` from its own directory first (file values win over
  inherited variables), so manual runs see exactly what the systemd
  service sees.
- **Multiple guard logs per notifier** — `PHPGUARD_LOG` now accepts a
  comma-separated list of paths and shell wildcards (e.g.
  `/var/log/php8.6-guard.log,/home/*/guard-cli.log`). The notifier keeps
  one `tail -F` per resolved file and re-expands the spec every 30 s, so
  wildcard-matched log files created after startup are picked up
  automatically. This covers CLI PHP runs by normal users: guard then
  logs to a per-user file the global (root-owned) log misses, and one
  notifier tails all of them. `--check` lists every resolved file.
- **Notifier message language (en/zh/pl).** The notifier's own output
  (`--check`/`--test` reports, fatal configuration messages) and the
  static labels inside WeCom notices can switch between English
  (default), Chinese (中文) and Polish (polski) via the `NOTIFIER_LANG`
  config setting or the new `--lang` CLI flag (the flag wins). Event
  data (function names, URLs, rules, actions) is never translated;
  unknown language values fall back to English with a warning.
- **Unconfigured services cannot restart-loop.** Configuration errors
  (missing or still-placeholder `WECOM_URL_BLOCK` — the sample
  `…key=YOUR_…_KEY` counts as not configured — and any invalid webhook
  URL) now exit with code 2 in every mode, and the unit sets
  `RestartPreventExitStatus=2`: starting the service before it is
  configured reports the problem to the journal once and stays stopped
  instead of restart-looping every 5 seconds.
- **Polish and Chinese documentation updated to match the English doc**
  for all changes in this release (hooks, log format, syslog/fail2ban,
  notifier systemd service, multi-log `PHPGUARD_LOG`, request_id,
  design notes).
- `mail()` and `mb_send_mail()` are hooked like the other dangerous
  functions (the 5th parameter is the sendmail argument-injection vector
  and the receiver of the `putenv()`/`LD_PRELOAD` chain; `mb_send_mail`
  is hooked lazily at the first request when mbstring loads after
  guard). The obsolete "mail() is not hooked" startup warning is gone,
  and the shipped rules gain `mail`/`mb_send_mail` 5th-parameter rules.
- Log-only visibility hooks, off by default: `guard.include_hook=1`
  records `include`/`require` of attacker-controlled paths (stream
  wrappers such as `php://filter`, `/tmp` staging) via a
  `zend_compile_file` hook — the log line shows which attacker path got
  executed, complementing the exec-family hooks that show what the shell
  then did; `guard.error_log_hook=1` records `error_log()` calls. Both
  never block, so they cannot take a busy application down; rules named
  `include` shape what is logged. `tests/test_include_hook.php`.
- Per-rule `action=log`: a matching rule records its rule text and
  allows the call — the staged-rollout path from `log` to
  `block_pattern`, one rule at a time. A matching `action=log` rule
  never shadows a blocking rule: blocking wins regardless of rule order
  (fail-safe). `tests/test_rule_action_log.php`.
- `guard.backtrace_log=1`: frame list on every logged line (LOG/ALLOW
  too), not only BLOCK — the hunting mode for the default `mode=log`
  deployment. `tests/test_backtrace_log.php`.
- `guard.log_request_vars=1`: BLOCK lines capture
  `$_GET`/`$_POST`/`$_COOKIE` (where the exploit payload usually lives)
  as a trailing tab field, bounded by `guard.max_arg_length`, with
  secret-looking keys (`password`, `token`, `api_key`, …) redacted to
  `***` before the value ever reaches the log. `tests/test_request_vars.php`.
- `HTTP_REFERER` is recorded as a trailing tab field (frequently the
  entry point of the exploit chain); the pipe-field count — and every
  existing parser — is unchanged, and the notifier parses it (older
  three-field lines still parse).
- `guard.log_channel = file|syslog|both`: BLOCK events can additionally
  (or exclusively) go to syslog (`php-guard`, `LOG_PID`, `LOG_AUTH`) —
  journald/`auth.log`, where existing monitoring sees them. A ready
  fail2ban filter ships in `packaging/fail2ban-filter.conf`
  (`REMOTE_ADDR`-anchored `<HOST>` match on `| BLOCK |` lines; the
  field escaping guarantees a crafted argument cannot forge one).
  `tests/test_syslog_channel.php`.
- `request_id` now embeds a host-boot segment (first 16 hex chars of
  `/proc/sys/kernel/random/boot_id`) plus 64 random bits from
  `getrandom(2)` (falling back to `/dev/urandom`), making it unique
  between hosts and boots even on the degraded randomness fallback.
  `tests/test_request_id.php`.
- Log timestamps are ISO-8601 UTC with millisecond precision
  (`2026-12-28T12:34:56.789Z`) for unambiguous correlation with access
  logs, journald and the notifier.

### Changed (performance)

- The log stream is cached per path (opened once, `flock` + `fflush` per
  line) instead of open/`fstat`/close per line: ~2–3 syscalls saved per
  logged call, measured ~26% faster on a 5000-call hooked+logged loop.
  Rotation is picked up automatically within ~1 s (`create`-style reopens,
  `copytruncate` resumes on the per-write size check).
  `tests/test_log_rotation.php`.
- The shell-normalization pass runs only in `block_pattern` mode: in
  `log` mode its result was discarded and in `block_all` rules are never
  evaluated.
- `request_id` randomness uses the `getrandom(2)` syscall when available
  (one syscall instead of open+read+close of `/dev/urandom` per request).
- The rules/whitelist reload-mtime bookkeeping uses atomics (ZTS torn-read
  safety; the reload itself was already serialized).

### Removed

- Duplicate `safe_uri()` definition in `guard-notifier.py` (the second,
  silently shadowing copy); the notifier now also understands the new
  trailing log fields (referer, request vars) and shows the referer in
  notices.

## [0.0.2-alpha] - 2026-12-28

### Added

- Extended rule and whitelist syntax with optional `field=pattern` conditions
  (ANDed). Supported fields: `file`, `backtrace_file`, `header`,
  `header.<Name>`, `user_agent`. Glob wildcards (`*`) via `fnmatch` (no
  `FNM_PATHNAME`) and quoted values are supported. Classic two-token rules
  remain fully backward compatible.
- Rule matching for the process-execution functions (`exec`, `system`,
  `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`) also
  evaluates a **shell-normalized** copy of the stringified arguments:
  quote stripping, `\x`/octal and ANSI-C `$'…'` escape decoding,
  `${IFS}`/`$IFS` expansion to a space, and unquoted newline/tab folding.
  Obfuscations such as `c'a't /etc/passwd`, `cat${IFS}/etc/passwd` or
  `$'ca\x74'` are now matched by plain rules (regex detection of arbitrary
  shell commands remains unsolvable — see the security notes).
- Bounded array rendering: array arguments are stringified as
  `[elem1 elem2 …]` (strings/ints inlined, up to 8 elements, nesting
  depth 1; deeper or empty arrays render as `<array>`) instead of the
  opaque `<array>`. This makes `proc_open(['/bin/sh','-c',$cmd])` and
  `pcntl_exec` argv visible to rules.
- Quote-aware lexer for rule lines.
- Per-request HTTP header cache for efficient named-header matching.
- `guard.max_arg_length` (default 65536 = 64 KiB) — hard cap on the string
  used for regex matching and logging. Prevents memory/CPU amplification
  and one-request disk-fill from huge arguments. In blocking modes an
  oversize capture is blocked with the synthetic rule `(oversize_args)`
  (fail closed); logged captures are truncated with an explicit
  ` ...[guard:TRUNCATED]` marker so operators can tell a truncated capture
  from a complete one.
- CLI context in log lines: when `guard.backtrace=1` and the SAPI is `cli`
  or `phpdbg`, every entry (including LOG/ALLOW, which normally carry no
  frame list) is annotated with
  `[cli:user=…,script=…,parent=…]` (effective user incl. `sudo:` note,
  entry-point script, parent process name on Linux).
- WeCom notifier source labelling (`src: …`) with configurable
  `NOTIFIER_SOURCE_LABEL` and automatic fallback (hostname → FQDN →
  HTTP_HOST → REMOTE_ADDR).
- WeCom notifier hardening: exfil guard (on by default) redacts
  secret-looking values and strips URI query strings unless
  `NOTIFIER_INCLUDE_URI_QUERY=1`; arguments and backtraces are omitted
  unless `NOTIFIER_INCLUDE_ARGS` / `NOTIFIER_INCLUDE_BACKTRACE` is set;
  `NOTIFIER_ARG_MAX` / `NOTIFIER_BT_MAX` truncate fields; webhook URLs
  are validated at startup (HTTPS, no credentials, host must be in
  `NOTIFIER_ALLOWED_WEBHOOK_HOSTS`, default `qyapi.weixin.qq.com`);
  every interpolated field is markdown-escaped; dropped events on a full
  queue are counted and logged.
- Rules and whitelist files are loaded through the same hardened path as
  directory policies: `O_NOFOLLOW`, owner/group checked against
  `guard.policy_owner` / `guard.policy_group`, refusal of world-writable
  and non-regular files, and a 4 MiB size limit.
- Load-time rule validation: unknown or malformed field conditions,
  unterminated quotes, stray tokens after conditions, and a known field
  name misused as the args pattern each reject the line with a warning;
  rules are capped at 32 tokens per line.
- Load-time warning for whitelist entries keyed on client-controlled
  `header.*` / `user_agent` conditions (spoofable bypass by construction).
- Additional startup warnings: `mail()` is not hooked and its 5th
  parameter is a sendmail argument-injection vector; `block_pattern` is a
  best-effort denylist notice.
- Packaging: example `logrotate.conf` and default `whitelist.conf`.
- Tests covering field-matching behaviour.

### Changed

- Default value of `guard.empty_rules_action` is now `block` (fail-closed).
- Default value of `guard.whitelist_file` is now
  `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf` (was empty); the
  package ships a default whitelist with no active entries.
- Request ID generation prefers `/dev/urandom`: `request_id` has the form
  `<32 hex digits>-<pid>-<nanoseconds>-<counter>`, where the hex portion
  is 128 random bits (fallback without `/dev/urandom`:
  pid/time/clock/rand).

### Fixed

- Nested function definition in `guard_build_hash()`, uninitialized
  atomics, and a duplicated (shadowed) `tokens` array declaration that
  broke the build; the rule token cap is now a single 32-token limit
  (lines that exceed it are rejected with a warning).
- `pcntl_exec` argv (and other array arguments) are now visible to rules
  via the bounded array rendering.
- Test suite: PHP 7.0 support, `proc_open` warning on PHP 7.0–7.3, and
  the internal proxy header test.
- `packaging/logrotate.conf` no longer pins a user/group; logrotate
  uses its defaults.

### Security

- Field conditions enable finer-grained rules (e.g. block `exec` only from
  upload directories) without weakening the model. `block_all` via directory
  policies remains the only bypass-resistant mode.
- `max_arg_length` closes a log-flood / DoS vector from multi-megabyte
  arguments, and fails closed (blocks) in blocking modes.
- Shell normalization and bounded array rendering close the classic
  quote / `${IFS}` / escape-encoded and array-wrapped `proc_open()`
  evasions for the hooked process functions — while remaining
  best-effort heuristics, not a guarantee.
- Rules, whitelist and policy files are opened with `O_NOFOLLOW` and
  ownership/world-writability checks, so a PHP-worker-writable or
  symlinked rules file is refused instead of silently loaded.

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