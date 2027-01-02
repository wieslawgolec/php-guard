#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "guard_internal.h"

#define GUARD_VERSION "0.0.5-alpha"

/* Stringify PHP_MAJOR_VERSION / PHP_MINOR_VERSION into "8.1" form */
#define GUARD_STR_HELPER(x) #x
#define GUARD_STR(x)        GUARD_STR_HELPER(x)
#define GUARD_PHP_MM        GUARD_STR(PHP_MAJOR_VERSION) "." GUARD_STR(PHP_MINOR_VERSION)

#define GUARD_DEFAULT_RULES_FILE "/etc/php-guard/" GUARD_PHP_MM "/rules.conf"
#define GUARD_DEFAULT_EXCEPTION_FILE "/etc/php-guard/" GUARD_PHP_MM "/whitelist.conf"
#define GUARD_DEFAULT_POLICY_DIR "/etc/php-guard/" GUARD_PHP_MM "/policy.d"
#define GUARD_DEFAULT_LOG_FILE   "/var/log/php" GUARD_PHP_MM "-guard.log"

#ifdef ZTS
# if PHP_VERSION_ID < 80000
ZEND_TSRMLS_CACHE_DEFINE()
# endif
#endif

/* Base (php.ini / pool) values of guard.mode and guard.allow_log_file,
 * captured once at MINIT after the INI entries are registered.
 * guard_apply_dir_policy() writes GUARD_G(mode)/GUARD_G(allow_log_file)
 * directly for the matching request.  RINIT restores these base values
 * before the policy is re-applied, so a directory override can never leak
 * into a later request served by the same worker process (which would be
 * fail-open whenever the leaked mode is weaker than the base mode, e.g. a
 * "log" policy bleeding into requests whose base mode is block_all). */
static zend_long guard_base_mode = GUARD_MODE_LOG;
static char     *guard_base_allow_log_file = NULL;

#if PHP_VERSION_ID < 80000
#ifndef RETURN_THROWS
#define RETURN_THROWS() return
#endif
#ifndef ZEND_PARSE_PARAMETERS_NONE
#define ZEND_PARSE_PARAMETERS_NONE() \
    do { \
        if (zend_parse_parameters_none() == FAILURE) { \
            return; \
        } \
    } while (0)
#endif
typedef zend_op_array *(*guard_compile_string_t)(zval *, char *);
#elif PHP_VERSION_ID < 80200
typedef zend_op_array *(*guard_compile_string_t)(zend_string *, const char *);
#else
typedef zend_op_array *(*guard_compile_string_t)(zend_string *, const char *,
                                                     zend_compile_position);
#endif

static guard_compile_string_t orig_compile_string = NULL;

/* Per-process request counter for unique request_id (safe under ZTS via atomic) */
static atomic_ullong guard_request_counter = 0;

/* Rules/whitelist mtime seen at the last reload.  Atomics (not plain
 * statics) so concurrent RINIT threads under ZTS cannot observe torn
 * values; the actual reload remains serialized by GUARD_LOCK inside
 * guard_load_rules(). */
static atomic_llong guard_last_rules_mtime     = 0;
static atomic_llong guard_last_whitelist_mtime  = 0;

/* CLOCK_MONOTONIC seconds of the last rules/whitelist reload check — set
 * by every load path (MINIT, the RINIT auto-reload, guard_reload()).  With
 * guard.reload_interval > 0 the stat()-based check of RINIT runs only
 * once per interval per worker; the compare-exchange in
 * guard_maybe_reload_rules() lets exactly one ZTS thread perform it. */
static atomic_llong guard_last_reload_check = 0;

ZEND_DECLARE_MODULE_GLOBALS(guard)

PHP_GINIT_FUNCTION(guard)
{
    guard_globals->log_file       = GUARD_DEFAULT_LOG_FILE;
    guard_globals->allow_log_file = "";
    guard_globals->rules_file     = GUARD_DEFAULT_RULES_FILE;
    guard_globals->empty_rules_action = GUARD_EMPTY_RULES_BLOCK;
    guard_globals->policy_dir     = GUARD_DEFAULT_POLICY_DIR;
    guard_globals->whitelist_file = GUARD_DEFAULT_EXCEPTION_FILE;
    guard_globals->mode           = GUARD_MODE_LOG;
    guard_globals->backtrace      = 0;
    guard_globals->backtrace_log  = 0;
    guard_globals->policy_owner   = "root";
    guard_globals->policy_group   = "root";
    guard_globals->allow_runtime_reload = 0;
    guard_globals->max_log_lines_per_request = 1000;
    guard_globals->max_log_size = 104857600;   /* 100 MB */
    guard_globals->max_arg_length = 65536;     /* 64 KB */
    guard_globals->include_hook     = 0;
    guard_globals->error_log_hook = 0;
    guard_globals->log_request_vars = 0;
    guard_globals->redact_putenv = 1;      /* fail-safe: redact by default */
    guard_globals->log_channel      = 0;    /* GUARD_LOG_CHANNEL_FILE */
    guard_globals->log_format       = 0;    /* GUARD_LOG_FORMAT_TEXT */
    guard_globals->include_filter   = "";
    guard_globals->test_rule        = "";
    guard_globals->test_rule_file   = "";
    guard_globals->incoming_request_id_header = "";
    guard_globals->log_buffer       = 0;     /* opt-in: historic per-line writes */
    guard_globals->log_buffer_size  = 65536; /* 64 KiB flush cap              */
    guard_globals->reload_interval  = 0;     /* mtime check on every request   */
    memset(&guard_globals->log_buf, 0, sizeof(smart_str));
    guard_globals->log_lines_this_request = 0;
    guard_globals->log_limit_reached = 0;
    guard_globals->request_id     = NULL;
    guard_globals->hdr_built      = 0;
    guard_globals->hdr_blob       = NULL;
    guard_globals->hdr_map        = NULL;
}

/* Forward declaration required because the function is used in PHP_INI_BEGIN below */
static PHP_INI_MH(OnUpdateMode);
static PHP_INI_MH(OnUpdateEmptyRulesAction);
static PHP_INI_MH(OnUpdateLogChannel);
static PHP_INI_MH(OnUpdateLogFormat);
static PHP_INI_MH(OnUpdateReloadInterval);

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("guard.log_file", GUARD_DEFAULT_LOG_FILE,
                      PHP_INI_SYSTEM, OnUpdateString,
                      log_file, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.allow_log_file", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      allow_log_file, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.rules_file", GUARD_DEFAULT_RULES_FILE,
                      PHP_INI_SYSTEM, OnUpdateString,
                      rules_file, zend_guard_globals, guard_globals)
    PHP_INI_ENTRY("guard.empty_rules_action", "block",
                      PHP_INI_SYSTEM, OnUpdateEmptyRulesAction)
    STD_PHP_INI_ENTRY("guard.policy_dir", GUARD_DEFAULT_POLICY_DIR,
                      PHP_INI_SYSTEM, OnUpdateString,
                      policy_dir, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.policy_owner", "root",
                      PHP_INI_SYSTEM, OnUpdateString,
                      policy_owner, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.policy_group", "root",
                      PHP_INI_SYSTEM, OnUpdateString,
                      policy_group, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.whitelist_file", GUARD_DEFAULT_EXCEPTION_FILE,
                      PHP_INI_SYSTEM, OnUpdateString,
                      whitelist_file, zend_guard_globals, guard_globals)
    PHP_INI_ENTRY("guard.mode", "log", PHP_INI_SYSTEM, OnUpdateMode)
    STD_PHP_INI_ENTRY("guard.backtrace", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      backtrace, zend_guard_globals, guard_globals)
    /* Frames on every logged line (LOG/ALLOW/BLOCK), not only BLOCK.
     * This is the hunting mode: default deployments run mode=log, which
     * is exactly where the include chain of a webshell matters most. */
    STD_PHP_INI_ENTRY("guard.backtrace_log", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      backtrace_log, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.allow_runtime_reload", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      allow_runtime_reload, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.max_log_lines_per_request", "1000",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      max_log_lines_per_request, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.max_log_size", "104857600",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      max_log_size, zend_guard_globals, guard_globals)
    /* Cap the string that is regex-matched and logged per hooked call.
     * 0 disables the cap.  Without it a single exec()/eval() call with a
     * multi-megabyte argument (bounded only by post_max_size / memory_limit)
     * is captured, escaped and regex-scanned whole, and appended to the
     * guard log as one huge line: memory/CPU amplification and a one-request
     * disk-fill vector. */
    STD_PHP_INI_ENTRY("guard.max_arg_length", "65536",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      max_arg_length, zend_guard_globals, guard_globals)
    /* Log-only visibility hooks.  Both are OFF by default: include is on
     * the hot path of every framework request, and error_log() is used
     * for ordinary diagnostics.  When enabled they only record calls in
     * the guard log; they never block and ignore the mode (except none).
     * Rules with the function name "include" shape what gets logged for
     * include/require; error_log calls are logged unconditionally. */
    STD_PHP_INI_ENTRY("guard.include_hook", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      include_hook, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.error_log_hook", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      error_log_hook, zend_guard_globals, guard_globals)
    /* Capture $_GET/$_POST/$_COOKIE on BLOCK lines (the exploit payload
     * usually lives there: ?cmd=..., POST body of a webshell request).
     * Secret-looking keys are redacted to an ERE shape of their value
     * (e.g. [0-9a-f]{32}) so a whitelist rule can be written straight
     * from the log line; the whole field is bounded by
     * guard.max_arg_length.  BLOCK lines only: the cost is paid exactly
     * when the forensic content matters. */
    STD_PHP_INI_ENTRY("guard.log_request_vars", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      log_request_vars, zend_guard_globals, guard_globals)
    /* Redact the VALUE of secret-looking names in putenv() arguments on
     * log lines ("SECRET=abc" -> "SECRET=[A-Za-z0-9]{3}") with the same
     * shape scheme.  Default on (fail-safe): putenv carries LD_PRELOAD,
     * SMTP passwords and API keys handed to child processes. */
    STD_PHP_INI_ENTRY("guard.redact_putenv", "1",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      redact_putenv, zend_guard_globals, guard_globals)
    /* Where guard lines go: "file" (default, unchanged), "syslog"
     * (BLOCK events only, via openlog("php-guard", LOG_PID, LOG_AUTH) —
     * lands in journald/auth.log where existing infra sees them), or
     * "both". */
    PHP_INI_ENTRY("guard.log_channel", "file", PHP_INI_SYSTEM,
                  OnUpdateLogChannel)
    /* Line format of the file channel: "text" (default — the historic
     * pipe/tab format, byte for byte) or "json" (one JSON object per
     * line with the same fields, typed, for SIEM/log-shipper
     * ingestion).  Net-neutral cost: the JSON line is built in the
     * same single buffer the text line's fprintf consumes, and only
     * when a hooked call is actually logged. */
    PHP_INI_ENTRY("guard.log_format", "text", PHP_INI_SYSTEM,
                  OnUpdateLogFormat)
    /* Opt-in fast prefilter for guard.include_hook: comma-separated
     * path prefixes ("/tmp/", "/dev/shm", "/var/www/uploads/") and
     * stream-wrapper prefixes ("php://", "data://") whose entries are
     * the ONLY include/require paths that may produce a log line or
     * run the include rules; the special entry "://" means "any stream
     * wrapper".  Empty (default) keeps the previous behaviour: every
     * included path is checked against the indicators and the include
     * rules.  Framework apps (Laravel/Symfony include hundreds of
     * files per request) set this to skip the whole hook body for
     * paths that cannot match. */
    STD_PHP_INI_ENTRY("guard.include_filter", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      include_filter, zend_guard_globals, guard_globals)
    /* Offline rule tester (CLI/phpdbg only).  When set to
     * "<function> <args>" the extension prints, at request startup, a
     * report of every loaded rule/whitelist entry matched against the
     * sample call (raw and shell-normalized) plus the verdict each
     * mode would produce, then forces guard.mode=none for the rest of
     * the request (nothing is blocked while testing).  Refused with a
     * startup warning on web SAPIs — a stray php.ini entry can never
     * disable guard on a production pool. */
    STD_PHP_INI_ENTRY("guard.test_rule", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      test_rule, zend_guard_globals, guard_globals)
    /* Optional file context for the tester: the value rules with a
     * file= condition are evaluated against (the file the call would
     * be made from).  Only meaningful together with guard.test_rule. */
    STD_PHP_INI_ENTRY("guard.test_rule_file", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      test_rule_file, zend_guard_globals, guard_globals)
    /* Optional proxy/APM correlation: when set (e.g. "X-Request-ID"),
     * the value of that HTTP header becomes the request_id of every log
     * line of the request — linking BLOCK events to Nginx/CDN request
     * ids and APM traces.  The value is used verbatim only when it is
     * printable, free of separators that could break the log line, and
     * at most 128 bytes; anything else falls back to the internal
     * generator.  Empty (default) always generates. */
    STD_PHP_INI_ENTRY("guard.incoming_request_id_header", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      incoming_request_id_header,
                      zend_guard_globals, guard_globals)
    /* Optional batching: buffer LOG lines in a request-scoped buffer and
     * write them once (RSHUTDOWN, buffer cap, or before the next
     * synchronous line) instead of paying lock/flock/fflush per event.
     * BLOCK and ALLOW lines are never buffered — forensic evidence is
     * written the moment it is produced.  OFF by default: the default
     * mode is `log`, and an operator's audit rows must reach the file
     * when the event happens (visible to a `tail -f`, and surviving a
     * request that is killed without a shutdown — FPM's
     * request_terminate_timeout sends SIGTERM).  Opt in explicitly for
     * LOG floods; guard.log_buffer=0 keeps the historic per-line writes. */
    STD_PHP_INI_ENTRY("guard.log_buffer", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      log_buffer, zend_guard_globals, guard_globals)
    /* Flush cap for the LOG line buffer: when the buffered bytes exceed
     * this size, the buffer is written out immediately (bounds the
     * memory a single request can pin in the worst LOG flood, on top of
     * guard.max_log_lines_per_request).  0 disables the cap — the buffer
     * is then flushed only at request end / before a synchronous line. */
    STD_PHP_INI_ENTRY("guard.log_buffer_size", "65536",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      log_buffer_size, zend_guard_globals, guard_globals)
    /* Throttle of the per-request reload check.  Every RINIT compares the
     * mtime of guard.rules_file and guard.whitelist_file (two stat()
     * calls) and, when guard.policy_dir is configured, resolves the
     * script path with realpath() for the directory-policy lookup.  With
     * guard.reload_interval=N (seconds) each worker performs that check
     * at most once per N seconds — a request that triggers no hooked
     * function then runs an RINIT without a single guard syscall.  The
     * trade-off is latency: a rules change is picked up within N seconds
     * instead of at the next request, and guard_reload() (the explicit
     * runtime reload) stays immediate.  0 (default) keeps the historic
     * check on every request. */
    PHP_INI_ENTRY("guard.reload_interval", "0", PHP_INI_SYSTEM,
                  OnUpdateReloadInterval)
PHP_INI_END()

static int guard_random_bytes(void *buf, size_t len)
{
#if defined(__linux__) && defined(SYS_getrandom)
    /* getrandom(2): one syscall, no fd lifecycle (the /dev/urandom path
     * costs open+read+close per call).  Fall back to the fd path when
     * the syscall is unavailable or fails. */
    {
        size_t off = 0;
        while (off < len) {
            ssize_t n = (ssize_t)syscall(SYS_getrandom,
                                         (char *)buf + off,
                                         len - off, 0);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            off += (size_t)n;
        }
        if (off == len) {
            return 0;
        }
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, (char *)buf + off, len - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

/* Host-boot segment of the request_id: the first 16 hex chars of
 * /proc/sys/kernel/random/boot_id (unique per host-boot), read once per
 * process.  With getrandom() the random half already makes collisions
 * implausible; the boot segment additionally guarantees uniqueness
 * BETWEEN HOSTS AND BOOTS even on the degraded pid/time/clock/rand
 * fallback, where the same pid at the same second on two hosts would
 * otherwise collide.  Fallback when boot_id is unreadable: 8 fresh
 * random bytes. */
static char guard_boot_segment[17] = "";

static void guard_boot_segment_init(void)
{
    static const char h[] = "0123456789abcdef";
    char raw[64];
    ssize_t got = -1;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t off = 0;
        while (off < sizeof(raw) - 1) {
            ssize_t n = read(fd, raw + off, sizeof(raw) - 1 - off);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                break;
            }
            off += (size_t)n;
        }
        raw[off] = '\0';
        got = (ssize_t)off;
        close(fd);
    }

    /* Strip dashes/newlines, keep the first 16 hex chars. */
    if (got > 0) {
        size_t o = 0;
        for (ssize_t i = 0; i < got && o < 16; i++) {
            char c = raw[i];
            if ((c >= '0' && c <= '9') ||
                (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F')) {
                guard_boot_segment[o++] = (char)tolower((unsigned char)c);
            }
        }
        guard_boot_segment[o] = '\0';
        if (o >= 8) {
            return;
        }
    }

    /* Fallback: 8 random bytes, 16 hex chars. */
    unsigned char rnd[8];
    if (guard_random_bytes(rnd, sizeof(rnd)) == 0) {
        for (size_t i = 0; i < sizeof(rnd); i++) {
            guard_boot_segment[i * 2]     = h[rnd[i] >> 4];
            guard_boot_segment[i * 2 + 1] = h[rnd[i] & 0x0f];
        }
        guard_boot_segment[16] = '\0';
    } else {
        snprintf(guard_boot_segment, sizeof(guard_boot_segment),
                 "%08x%08x", (unsigned)getpid(), (unsigned)time(NULL));
    }
}

static void guard_generate_request_id(void)
{
    if (guard_boot_segment[0] == '\0') {
        GUARD_LOG_LOCK();
        if (guard_boot_segment[0] == '\0') {
            guard_boot_segment_init();
        }
        GUARD_LOG_UNLOCK();
    }

    unsigned char rnd[8];
    char hex[17];
    static const char h[] = "0123456789abcdef";

    if (guard_random_bytes(rnd, sizeof(rnd)) == 0) {
        for (size_t i = 0; i < sizeof(rnd); i++) {
            hex[i * 2]     = h[rnd[i] >> 4];
            hex[i * 2 + 1] = h[rnd[i] & 0x0f];
        }
        hex[16] = '\0';
    } else {
        /* getrandom() and /dev/urandom both failed — a broken host.  The
         * old fallback was time() ^ rand(), where rand() is seeded with 1
         * by default on glibc (srand() is never called) and is trivially
         * guessable — a predictable request_id defeats log correlation,
         * fail2ban matching and notifier dedup.  Mix in the pid, a stack
         * address (ASLR) and both rand() draws.  This is NOT
         * cryptographic — it is merely not enumerable by brute-forcing
         * 2^32.  Warn once so the operator can see the process is
         * degraded. */
        static zend_bool warned = 0;
        if (!warned) {
            warned = 1;
            php_error_docref(NULL, E_WARNING,
                "guard: request_id entropy degraded - getrandom() and "
                "/dev/urandom both unavailable; falling back to weak sources");
        }
        uintptr_t addr = (uintptr_t)&hex;
        uint32_t mix = (uint32_t)time(NULL)
                     ^ ((uint32_t)getpid() << 16)
                     ^ (uint32_t)(addr & 0xffffffffu)
                     ^ (uint32_t)((uint64_t)addr >> 32)
                     ^ (uint32_t)rand();
        for (int i = 0; i < 8; i++) {
            hex[i * 2]     = h[(mix >> (i * 4)) & 0xf];
            hex[i * 2 + 1] = h[(mix >> (i * 4 + 4)) & 0xf];
        }
        hex[16] = '\0';
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    unsigned long long ns =
        (unsigned long long)ts.tv_sec * 1000000000ULL +
        (unsigned long long)ts.tv_nsec;
    unsigned long long cnt = atomic_fetch_add(&guard_request_counter, 1);

    char buf[160];
    int n = snprintf(buf, sizeof(buf), "%s-%s-%d-%llu-%llu",
                     guard_boot_segment, hex, (int)getpid(), ns, cnt);

    if (GUARD_G(request_id)) {
        zend_string_release(GUARD_G(request_id));
    }
    GUARD_G(request_id) = zend_string_init(buf, n > 0 ? (size_t)n : 0, 0);
}

/* guard.incoming_request_id_header — the _SERVER key for an HTTP header
 * name ("X-Request-ID" → "HTTP_X_REQUEST_ID"), PHP-FPM style.  Returns 0
 * and leaves key untouched when the setting is not a usable header name. */
static size_t guard_incoming_header_key(const char *hdr, char *key,
                                        size_t key_size)
{
    size_t n = 0;
    key[n++] = 'H';
    key[n++] = 'T';
    key[n++] = 'T';
    key[n++] = 'P';
    key[n++] = '_';
    for (const char *p = hdr; *p; p++) {
        char c = *p;
        if (c == '-') {
            c = '_';
        } else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9'))) {
            return 0;   /* not a plain header name — refuse */
        }
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - 'a' + 'A');
        }
        if (n + 1 >= key_size) {
            return 0;
        }
        key[n++] = c;
    }
    key[n] = '\0';
    return n;
}

/* Validate a proxy-supplied request id: printable ASCII only, none of the
 * characters that could break the log line (the text format writes the
 * request_id unescaped), no internal whitespace, bounded length.  Returns
 * a new zend_string or NULL (caller falls back to the generator). */
static zend_string *guard_incoming_request_id(const char *hdr)
{
    char key[160];
    size_t key_len = guard_incoming_header_key(hdr, key, sizeof(key));
    if (key_len == 0) {
        return NULL;
    }

    zval *server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) {
        /* CLI or a SAPI/script that has not materialized the jumbo
         * entry: fall back to the symbol table like guard_log.c does. */
        zval *sym = zend_hash_str_find(&EG(symbol_table), "_SERVER",
                                       sizeof("_SERVER") - 1);
        if (sym && Z_TYPE_P(sym) == IS_ARRAY) {
            server = sym;
        } else {
            return NULL;
        }
    }

    zval *v = zend_hash_str_find(Z_ARRVAL_P(server), key, key_len);
    if (!v || Z_TYPE_P(v) != IS_STRING) {
        return NULL;
    }

    const char *s   = Z_STRVAL_P(v);
    size_t      len = Z_STRLEN_P(v);
    /* Trim surrounding whitespace; proxies occasionally pad. */
    while (len > 0 && (s[0] == ' ' || s[0] == '\t')) { s++; len--; }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) { len--; }

    if (len == 0 || len > 128) {
        return NULL;
    }
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-' || c == ':')) {
            return NULL;
        }
    }
    return zend_string_init(s, len, 0);
}

/* Lazy request_id: built on the first logged event, not in RINIT — a
 * request that never triggers a hooked function never pays for the
 * getrandom() draw, the clock read or the formatting.  guard.log_buffer
 * interacts with this by design: buffered LOG lines are built by the
 * writer, which calls this before it touches the id. */
void guard_ensure_request_id(void)
{
    if (GUARD_G(request_id)) {
        return;
    }

    /* Proxy/APM correlation first: a configured incoming header wins over
     * the generated id, so the guard line carries the exact same
     * correlation key the reverse proxy and the APM recorded. */
    const char *hdr = GUARD_G(incoming_request_id_header);
    if (hdr && *hdr) {
        zend_string *incoming = guard_incoming_request_id(hdr);
        if (incoming) {
            GUARD_G(request_id) = incoming;
            return;
        }
    }

    guard_generate_request_id();
}

zend_long guard_mode_from_string(const char *v)
{
    if (!v) {
        return -1;
    }
    if (strcasecmp(v, "block_all") == 0)     return GUARD_MODE_BLOCK_ALL;
    if (strcasecmp(v, "block_pattern") == 0) return GUARD_MODE_BLOCK_PATTERN;
    if (strcasecmp(v, "log") == 0)           return GUARD_MODE_LOG;
    /* Same vocabulary as the guard.mode INI handler: "none" and
     * "disabled" are accepted here too, so a directory policy can express
     * exactly what -d guard.mode=none can. */
    if (strcasecmp(v, "none") == 0 ||
        strcasecmp(v, "disabled") == 0) return GUARD_MODE_NONE;
    return -1;
}

static int guard_check_block(const char *func_name, const char *args_str,
                                char **matched_rule,
                                guard_match_ctx *ctx)
{
    zend_long mode = GUARD_G(mode);

    /* none / disabled — completely skip all checking and logging decisions.
     * Checked BEFORE the guard_rule_set("") pre-set below: the hook and
     * eval paths already return early in NONE mode, but keep this fast
     * path allocation-free for every caller (the pre-set strdup'd a
     * string on every call).  All call sites NULL-check the rule text. */
    if (mode == GUARD_MODE_NONE) {
        if (matched_rule) *matched_rule = NULL;
        return 0;
    }

    if (matched_rule) *matched_rule = NULL;
    guard_rule_set(matched_rule, "");

    if (mode == GUARD_MODE_LOG) {
        /* Log mode never blocks.  The call is still classified against the
         * whitelist and the rules so the LOG line records WHY it passed:
         * "(whitelist)", the matched rule pattern (including rules that
         * would block in block_pattern mode), or empty when nothing
         * matched.  The WeCom notifier's LOG_HIT_FILTER builds on this. */
        GUARD_LOCK();
        if (guard_whitelist_allows(func_name, args_str, ctx)) {
            guard_rule_set(matched_rule, "(whitelist)");
            GUARD_UNLOCK();
            return 0;
        }
        /* The verdict is irrelevant here — log mode never blocks — but the
         * rule text (blocking pattern or action=log match) goes into the
         * LOG line. */
        guard_scan_rules(func_name, args_str, ctx, matched_rule);
        GUARD_UNLOCK();
        return 0;
    }
    if (mode == GUARD_MODE_BLOCK_ALL) {
        GUARD_LOCK();
        int wl = guard_whitelist_allows(func_name, args_str, ctx);
        GUARD_UNLOCK();
        if (wl) {
            guard_rule_set(matched_rule, "(whitelist)");
            return 0;
        }
        guard_rule_set(matched_rule, "(block_all)");
        return 1;
    }

    GUARD_LOCK();

    if (rules_count == 0) {
        switch (GUARD_G(empty_rules_action)) {
            case GUARD_EMPTY_RULES_BLOCK:
                guard_rule_set(matched_rule, "(no_rules)");
                GUARD_UNLOCK();
                return 1;
            case GUARD_EMPTY_RULES_LOG:
                guard_rule_set(matched_rule, "(no_rules)");
                GUARD_UNLOCK();
                return 0;
            case GUARD_EMPTY_RULES_ALLOW:
            default:
                guard_rule_set(matched_rule, "");
                GUARD_UNLOCK();
                return 0;
        }
    }

    if (guard_whitelist_allows(func_name, args_str, ctx)) {
        guard_rule_set(matched_rule, "(whitelist)");
        GUARD_UNLOCK();
        return 0;
    }

    int blocked = guard_scan_rules(func_name, args_str, ctx, matched_rule);

    GUARD_UNLOCK();
    return blocked;
}

static const char *guard_action_for(int block)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) return "NONE";
    if (block) return "BLOCK";
    if (GUARD_G(mode) == GUARD_MODE_LOG) return "LOG";
    return "ALLOW";
}

typedef void (*zif_handler)(INTERNAL_FUNCTION_PARAMETERS);
#define GUARD_HOOK_EXEC          0
#define GUARD_HOOK_SYSTEM        1
#define GUARD_HOOK_SHELL_EXEC    2
#define GUARD_HOOK_PASSTHRU     3
#define GUARD_HOOK_PROC_OPEN    4
#define GUARD_HOOK_POPEN         5
#define GUARD_HOOK_PCNTL_EXEC    6
#define GUARD_HOOK_PUTENV        7
#define GUARD_HOOK_DL            8
#define GUARD_HOOK_ASSERT        9
#define GUARD_HOOK_MAIL          10
#define GUARD_HOOK_MB_SEND_MAIL  11
#define GUARD_HOOK_ERROR_LOG     12
#define GUARD_HOOK_IMAP_OPEN     13
#define GUARD_HOOK_PCNTL_FORK    14  /* transparent: LOG buffer fix only */
#define GUARD_HOOK_COUNT         15

static zif_handler  orig_handlers[GUARD_HOOK_COUNT];
static const char  *hooked_names[GUARD_HOOK_COUNT];

static int guard_is_shell_func(const char *fn)
{
    return strcmp(fn, "exec") == 0 ||
           strcmp(fn, "system") == 0 ||
           strcmp(fn, "shell_exec") == 0 ||
           strcmp(fn, "passthru") == 0 ||
           strcmp(fn, "proc_open") == 0 ||
           strcmp(fn, "popen") == 0 ||
           strcmp(fn, "pcntl_exec") == 0;
}

/* --------------------------------------------------------------------- */
/* Shell normalization (process-execution functions, block_pattern only)  */
/*                                                                       */
/* Rules for exec/system/shell_exec/passthru/proc_open/popen/pcntl_exec  */
/* are also evaluated against a shell-normalized copy of the arguments.  */
/* The pass runs ONLY on that cold path — the process functions already  */
/* pay fork/execve, so a single bounded scan adds microseconds.          */
/*                                                                       */
/* The normalizer buffers one word at a time (words break at unquoted    */
/* whitespace, unquoted shell control characters |&;<>()` and folded     */
/* newlines/tabs), which since 0.0.5 additionally powers two cold-path   */
/* checks inside the same pass:                                          */
/*   - wildcard globs in absolute path words (/b?n/c?t) are expanded     */
/*     against the filesystem (guard_normalize_glob_word), so a rule on  */
/*     /bin/cat catches /b?n/c?t — what the shell actually executes;     */
/*   - encoded payloads are decoded and the printable text is appended   */
/*     to the normalized copy, so rules match what the shell will run    */
/*     rather than the ciphertext (guard_decode_pass, below).            */
/* Inputs without globs and decoder contexts normalize byte-identically  */
/* to the previous normalizer, and both additions only ever ADD match    */
/* candidates for the rule engine (fail-safe: more blocking, never less, */
/* and the raw-argument pass still runs first).                          */
/* --------------------------------------------------------------------- */

#ifndef FNM_PERIOD
#define FNM_PERIOD 0
#endif

/* Bounds for the glob expansion (see guard_normalize_glob_word).  The
 * directory-scan bound must comfortably cover real system directories
 * (/usr/bin on a stock distro holds well over a thousand entries), or
 * the primary use case (/b?n/c?t -> /bin/cat) would abort on the scan
 * bound instead of expanding.  Everything here runs only on the cold
 * shell-normalization path of block_pattern mode. */
#define GUARD_GLOB_MAX_WORD     1024  /* longest expanded word            */
#define GUARD_GLOB_MAX_CANDS    4     /* alternative paths kept           */
#define GUARD_GLOB_MAX_WILDCARD 6     /* wildcard components per word     */
#define GUARD_GLOB_MAX_DIRENTS  8192  /* directory entries scanned        */

/* --------------------------------------------------------------------- */
/* Encoded-payload decoding                                               */
/*                                                                       */
/* Decoding starts only when the command chain contains a decoder: a     */
/* pipe decoder (`base64 -d`, `openssl … -d -base64`, `base32 -d`,       */
/* `xxd -r -p`), the line reverser `rev`, or an interpreter handed       */
/* inline code (`python -c`, `perl -e`, `php -r`, `ruby -e`,             */
/* `node -e`).  Every printable payload that can be unwrapped is         */
/* appended to the normalized copy:                                      */
/*                                                                       */
/*   echo <b64>|base64 -d|sh                   one layer of base64        */
/*   echo <b64 of b64>|base64 -d|base64 -d|sh    nested layers (<= 3)    */
/*   echo <b64>|base64 -d|gunzip|sh             gzip/zlib blob (zlib)    */
/*   echo <hex>|xxd -r -p|sh                    hex                      */
/*   echo '<reversed text>'|rev|sh              reversed text            */
/*   php -r 'eval(base64_decode("…"));'         payload inside the code  */
/*   python3 -c "import base64;exec(…)"                                 */
/*                                                                       */
/* Each unwrapped payload is unwrapped again (a layer may hide another), */
/* and the pass never executes anything.  It is bounded in every         */
/* dimension — tokens, embedded runs, nesting depth, inflate output and  */
/* the total number of appended bytes — and only ever adds match         */
/* candidates: the raw-argument pass still runs first, and a command     */
/* without a decoder context is left untouched.                          */
/* --------------------------------------------------------------------- */
#define GUARD_DEC_MAX_TOKENS     4     /* token-shaped words kept per call */
#define GUARD_DEC_MAX_TOKEN      1024  /* longest token / embedded run    */
#define GUARD_DEC_BUF            ((GUARD_DEC_MAX_TOKEN * 3) / 4 + 1)   /* decoded bytes of one token */
#define GUARD_DEC_MAX_DEPTH      3     /* nested encodings unwrapped      */
#define GUARD_DEC_MIN_EMBED      16    /* shortest embedded run decoded   */
#define GUARD_DEC_MAX_RUNS       8     /* embedded runs decoded per text  */
#define GUARD_DEC_BUDGET         32768 /* max decoded bytes appended/call */
#define GUARD_DEC_REV_TEXT       2048  /* normalized bytes reversed (rev) */
#ifdef HAVE_GUARD_ZLIB
#define GUARD_INFLATE_BUF        8192  /* inflate output cap per blob     */
#endif

/* Decoders present in the command chain (bit flags). */
#define GUARD_DEC_B64     0x01u
#define GUARD_DEC_B32     0x02u
#define GUARD_DEC_HEX     0x04u
#define GUARD_DEC_REV     0x08u
#define GUARD_DEC_INTERP  0x10u

static int guard_b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int guard_b32_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';        /* lenient: lower case */
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static int guard_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Does the word have the exact shape of a base64 token (>= 8 chars,
 * multiple of 4, alphabet only, '=' padding only at the end)? */
static zend_bool guard_token_b64(const char *w, size_t len)
{
    size_t i, pad = 0;

    if (len < 8 || len > GUARD_DEC_MAX_TOKEN || (len & 3) != 0) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (w[i] == '=') {
            pad++;
        } else {
            if (pad || guard_b64_val((unsigned char)w[i]) < 0) {
                return 0;
            }
        }
    }
    return pad <= 2;
}

static zend_bool guard_token_b32(const char *w, size_t len)
{
    size_t i, pad = 0;

    if (len < 8 || len > GUARD_DEC_MAX_TOKEN || (len & 7) != 0) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (w[i] == '=') {
            pad++;
        } else if (pad || guard_b32_val((unsigned char)w[i]) < 0) {
            return 0;
        }
    }
    return pad <= 6;
}

static zend_bool guard_token_hex(const char *w, size_t len)
{
    if (len < 8 || len > GUARD_DEC_MAX_TOKEN || (len & 1) != 0) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (guard_hex_val((unsigned char)w[i]) < 0) {
            return 0;
        }
    }
    return 1;
}

/* Cheap superset test deciding which words are kept for the decode pass
 * (base64, base32 and hex tokens all live in this alphabet). */
static zend_bool guard_token_shape(const char *w, size_t len)
{
    if (len < 8 || len > GUARD_DEC_MAX_TOKEN) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)w[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/' ||
              c == '=')) {
            return 0;
        }
    }
    return 1;
}

static zend_bool guard_b64_decode(const char *in, size_t inlen,
                                  char *out, size_t outsz, size_t *outlen)
{
    size_t o = 0;
    unsigned acc = 0;
    int bits = 0;

    for (size_t i = 0; i < inlen; i++) {
        int v;
        if (in[i] == '=') {
            break;                      /* padding terminates the data */
        }
        v = guard_b64_val((unsigned char)in[i]);
        if (v < 0) {
            return 0;
        }
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outsz) {
                return 0;
            }
            out[o++] = (char)((acc >> bits) & 0xff);
        }
    }
    *outlen = o;
    return 1;
}

static zend_bool guard_b32_decode(const char *in, size_t inlen,
                                  char *out, size_t outsz, size_t *outlen)
{
    size_t o = 0;
    unsigned acc = 0;
    int bits = 0;

    for (size_t i = 0; i < inlen; i++) {
        int v;
        if (in[i] == '=') {
            break;
        }
        v = guard_b32_val((unsigned char)in[i]);
        if (v < 0) {
            return 0;
        }
        acc = (acc << 5) | (unsigned)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outsz) {
                return 0;
            }
            out[o++] = (char)((acc >> bits) & 0xff);
        }
    }
    *outlen = o;
    return 1;
}

static zend_bool guard_hex_decode(const char *in, size_t inlen,
                                  char *out, size_t outsz, size_t *outlen)
{
    size_t o = 0;

    if ((inlen & 1) != 0) {
        return 0;
    }
    for (size_t i = 0; i < inlen; i += 2) {
        int hi = guard_hex_val((unsigned char)in[i]);
        int lo = guard_hex_val((unsigned char)in[i + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        if (o >= outsz) {
            return 0;
        }
        out[o++] = (char)((hi << 4) | lo);
    }
    *outlen = o;
    return 1;
}

/* Only printable decodes are appended: binary junk in the match subject
 * is noise, and a real payload is printable text. */
static zend_bool guard_decode_printable(const char *s, size_t len)
{
    if (len < 4) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\n' || c == '\r' || c == '\t') {
            continue;
        }
        if (c < 0x20 || c == 0x7f) {
            return 0;
        }
    }
    return 1;
}

#ifdef HAVE_GUARD_ZLIB
/* Inflate a gzip/zlib (or raw deflate) blob into out, stopping at the
 * output cap.  Returns 1 when at least four bytes were produced: a
 * complete stream, or the truncated prefix of one that expands past the
 * cap (a few hundred compressed bytes can hide megabytes — a "zip bomb"
 * must not pin memory here, and the prefix is still matchable text). */
static int guard_inflate(const unsigned char *in, size_t inlen,
                         unsigned char *out, size_t outsz, size_t *outlen)
{
    static const int wbits[2] = { 15 + 32, -15 };  /* zlib/gzip, raw deflate */
    int k;

    for (k = 0; k < 2; k++) {
        z_stream zs;
        int rc;

        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, wbits[k]) != Z_OK) {
            continue;
        }
        zs.next_in   = (Bytef *)in;
        zs.avail_in  = (uInt)inlen;
        zs.next_out  = out;
        zs.avail_out = (uInt)outsz;
        rc = inflate(&zs, Z_FINISH);
        *outlen = outsz - zs.avail_out;
        inflateEnd(&zs);
        if (*outlen < 4) {
            continue;
        }
        /* gzip/zlib: accept the truncated prefix too (Z_BUF_ERROR once
         * the cap is hit).  Raw deflate only when the stream ended
         * cleanly — random bytes otherwise "decompress" to garbage. */
        if (rc == Z_STREAM_END || (k == 0 && rc == Z_BUF_ERROR)) {
            return 1;
        }
    }
    return 0;
}
#endif

/* State of one decode pass (stack of the caller, cold path only). */
typedef struct {
    smart_str *out;        /* the normalized match subject being built   */
    unsigned   ctx;        /* GUARD_DEC_* decoders of the command chain  */
    int        depth;      /* nesting level of the payload being unwrapped */
    size_t     budget;     /* bytes still allowed to be appended         */
    char       dec[GUARD_DEC_BUF];          /* decoded bytes of one token */
    char       run[GUARD_DEC_MAX_TOKEN];    /* URL-safe -> standard copy  */
    char       rev[GUARD_DEC_REV_TEXT];     /* reversed text for rev(1)   */
#ifdef HAVE_GUARD_ZLIB
    unsigned char inf[GUARD_INFLATE_BUF];   /* inflate output             */
#endif
} guard_decode_ctx;

static void guard_decode_text(guard_decode_ctx *dc, const char *s, size_t len);

/* Append one unwrapped payload and keep unwrapping it — one layer of
 * encoding routinely hides the next. */
static void guard_decode_emit(guard_decode_ctx *dc, const char *s, size_t len)
{
    if (len == 0 || dc->budget == 0) {
        return;
    }
    if (len > dc->budget) {
        len = dc->budget;
    }
    smart_str_appendc(dc->out, ' ');
    smart_str_appendl(dc->out, s, len);
    dc->budget -= len;

    if (dc->depth < GUARD_DEC_MAX_DEPTH) {
        /* s may live in one of the scratch buffers the nested decodes
         * write into (a decoded token, an inflate output): recurse on a
         * private copy so the scan below never reads its own output. */
        char *copy = (char *)malloc(len);
        if (copy) {
            memcpy(copy, s, len);
            dc->depth++;
            guard_decode_text(dc, copy, len);
            dc->depth--;
            free(copy);
        }
    }
}

/* Decoded bytes: printable text is the payload; a compressed blob (the
 * `base64 -d | gunzip` shape) is inflated first.  Anything else — binary
 * that is not a zlib/gzip stream — is dropped, and the ciphertext stays
 * in the match subject exactly as before. */
static void guard_decode_bytes(guard_decode_ctx *dc,
                               const unsigned char *b, size_t blen)
{
    if (blen < 4) {
        return;
    }
    if (guard_decode_printable((const char *)b, blen)) {
        guard_decode_emit(dc, (const char *)b, blen);
        return;
    }
#ifdef HAVE_GUARD_ZLIB
    {
        size_t olen = 0;
        if (guard_inflate(b, blen, dc->inf, sizeof(dc->inf), &olen) &&
            guard_decode_printable((const char *)dc->inf, olen)) {
            guard_decode_emit(dc, (const char *)dc->inf, olen);
        }
    }
#endif
}

/* Decode s as ONE token with every decoder the command chain contains
 * (a hex string is also base64-shaped: let the printable check decide).
 * Returns 1 when s was a whole token of one of them. */
static int guard_decode_token(guard_decode_ctx *dc, const char *s, size_t len)
{
    size_t olen = 0;
    int decoded = 0;

    while (len && (s[len - 1] == ' ' || s[len - 1] == '\n' ||
                   s[len - 1] == '\r' || s[len - 1] == '\t')) {
        len--;
    }
    while (len && (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t')) {
        s++;
        len--;
    }
    if (len < 8 || len > GUARD_DEC_MAX_TOKEN) {
        return 0;
    }

    if ((dc->ctx & GUARD_DEC_B64) && guard_token_b64(s, len)) {
        if (guard_b64_decode(s, len, dc->dec, sizeof(dc->dec), &olen)) {
            decoded = 1;
            guard_decode_bytes(dc, (const unsigned char *)dc->dec, olen);
        }
    }
    if ((dc->ctx & GUARD_DEC_B32) && guard_token_b32(s, len)) {
        if (guard_b32_decode(s, len, dc->dec, sizeof(dc->dec), &olen)) {
            decoded = 1;
            guard_decode_bytes(dc, (const unsigned char *)dc->dec, olen);
        }
    }
    if ((dc->ctx & GUARD_DEC_HEX) && guard_token_hex(s, len)) {
        if (guard_hex_decode(s, len, dc->dec, sizeof(dc->dec), &olen)) {
            decoded = 1;
            guard_decode_bytes(dc, (const unsigned char *)dc->dec, olen);
        }
    }
    return decoded;
}

/* Character of an embedded run: base64 or base64url (python's
 * urlsafe_b64decode, JWT-style tokens), never the '=' padding. */
static int guard_run_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/' ||
           c == '-' || c == '_';
}

/* One embedded run: a payload carried INSIDE another text — the string
 * literal of `php -r 'eval(base64_decode("…"))'`, or a layer hidden in a
 * decoded payload. */
static void guard_decode_run(guard_decode_ctx *dc, const char *s, size_t len)
{
    size_t olen = 0, i, n;

    while (len && *s == '=') {        /* rev(1) moves the padding up front */
        s++;
        len--;
    }
    if (len < GUARD_DEC_MIN_EMBED) {
        return;
    }
    if (len > GUARD_DEC_MAX_TOKEN) {
        len = GUARD_DEC_MAX_TOKEN;
    }

    /* hex: bytes.fromhex('…'), pack('H*'), an inner xxd-style layer */
    if ((len & 1) == 0 && guard_token_hex(s, len) &&
        guard_hex_decode(s, len, dc->dec, sizeof(dc->dec), &olen)) {
        guard_decode_bytes(dc, (const unsigned char *)dc->dec, olen);
    }

    /* base64 / base64url: whole 4-character groups only, so unpadded
     * input still decodes */
    n = len & ~(size_t)3;
    if (n < GUARD_DEC_MIN_EMBED) {
        return;
    }
    for (i = 0; i < n; i++) {
        char c = s[i];
        dc->run[i] = (c == '-') ? '+' : (c == '_') ? '/' : c;
    }
    if (guard_b64_decode(dc->run, n, dc->dec, sizeof(dc->dec), &olen)) {
        guard_decode_bytes(dc, (const unsigned char *)dc->dec, olen);
    }
}

/* A text that may itself be encoded: try it as one token, else as the
 * carrier of embedded runs (a whole token has nothing embedded — its
 * only run is itself). */
static void guard_decode_text(guard_decode_ctx *dc, const char *s, size_t len)
{
    size_t i = 0;
    int runs = 0;

    if (guard_decode_token(dc, s, len)) {
        return;
    }

    while (i < len && runs < GUARD_DEC_MAX_RUNS) {
        size_t j;
        if (!guard_run_char((unsigned char)s[i])) {
            i++;
            continue;
        }
        j = i;
        while (j < len && j - i <= GUARD_DEC_MAX_TOKEN &&
               guard_run_char((unsigned char)s[j])) {
            j++;
        }
        /* '=' padding belongs to the run it follows ("…=="), a '=' in
         * the middle (key=value) separates two runs. */
        if (j - i >= 4 && j < len && s[j] == '=') {
            if (j + 1 < len && s[j + 1] == '=') {
                j += 2;
            } else {
                j++;
            }
        }
        if (j - i >= GUARD_DEC_MIN_EMBED) {
            runs++;
            guard_decode_run(dc, s + i, j - i);
        }
        i = j;
    }
}

/* The decode pass proper, after the word pass has built the normalized
 * text and gathered the decoder context. */
static void guard_decode_pass(guard_decode_ctx *dc,
                              const char (*tok)[GUARD_DEC_MAX_TOKEN],
                              const size_t *toklen, int ntok,
                              const char *s, size_t len)
{
    for (int i = 0; i < ntok; i++) {
        guard_decode_token(dc, tok[i], toklen[i]);
    }

    if (dc->ctx & GUARD_DEC_REV) {
        /* rev(1) reverses every line it is fed, so the next pipe stage
         * receives the reversed text: offer the reversed normalized
         * command as a match candidate (the leading words come last,
         * which rules do not care about). */
        size_t n = dc->out->s ? ZSTR_LEN(dc->out->s) : 0;
        if (n > sizeof(dc->rev)) {
            n = sizeof(dc->rev);
        }
        if (n >= 4) {
            const char *p = ZSTR_VAL(dc->out->s);
            for (size_t k = 0; k < n; k++) {
                dc->rev[k] = p[n - 1 - k];
            }
            guard_decode_emit(dc, dc->rev, n);
        }
    }

    if (dc->ctx & GUARD_DEC_INTERP) {
        /* The payload is a string literal inside the inline code: scan
         * the raw arguments for embedded runs. */
        guard_decode_text(dc, s, len);
    }
}

/* Decoder names recognized at the start of a pipeline stage. */
#define GUARD_TOOL_NONE  0
#define GUARD_TOOL_B64   1
#define GUARD_TOOL_B32   2
#define GUARD_TOOL_XXD   3

/* Word-by-word decoder context gathered during the word pass. */
typedef struct {
    unsigned ctx;            /* GUARD_DEC_* flags                       */
    int      prev_tool;      /* the previous word named this decoder    */
    int      interp_words;   /* words still to inspect for an inline-code flag */
    int      openssl_seen, openssl_dec, openssl_b64;
    char     tok[GUARD_DEC_MAX_TOKENS][GUARD_DEC_MAX_TOKEN];
    size_t   toklen[GUARD_DEC_MAX_TOKENS];
    int      ntok;
} guard_norm_state;

/* `-d`, `-D`, `--decode`, or a short option cluster holding `d` (`-di`,
 * `-id` — GNU base64's --ignore-garbage). */
static int guard_is_decode_flag(const char *w)
{
    size_t n = strlen(w);

    if (strcmp(w, "-d") == 0 || strcmp(w, "-D") == 0 ||
        strcmp(w, "--decode") == 0) {
        return 1;
    }
    return n >= 2 && n <= 3 && w[0] == '-' && w[1] != '-' &&
           strchr(w, 'd') != NULL;
}

/* `xxd -r`, `-rp`, `-rps`, `--reverse`. */
static int guard_is_xxd_reverse(const char *w)
{
    size_t n = strlen(w);

    if (strcmp(w, "--reverse") == 0) {
        return 1;
    }
    return n >= 2 && n <= 4 && w[0] == '-' && w[1] != '-' &&
           strchr(w, 'r') != NULL;
}

/* python, python3, python3.12, perl, php, ruby, node, nodejs, deno, lua:
 * interpreters that take code (and therefore an encoded payload) inline. */
static int guard_is_interpreter(const char *base)
{
    static const char *const names[] = {
        "perl", "php", "ruby", "node", "nodejs", "deno", "lua", NULL
    };

    if (strncmp(base, "python", 6) == 0) {
        for (const char *p = base + 6; *p; p++) {
            if (!(( *p >= '0' && *p <= '9') || *p == '.')) {
                return 0;
            }
        }
        return 1;
    }
    for (int i = 0; names[i]; i++) {
        if (strcmp(base, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* The inline-code option of an interpreter: python -c, perl -e/-E,
 * php -r/-R/-B/-E, ruby -e, node -e/-p/--eval/--print. */
static int guard_is_inline_code_flag(const char *w)
{
    static const char *const flags[] = {
        "-c", "-e", "-E", "-r", "-R", "-B", "-p", "-pe",
        "--eval", "--print", NULL
    };

    if (w[0] != '-') {
        return 0;
    }
    for (int i = 0; flags[i]; i++) {
        if (strcmp(w, flags[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Record one flushed word: token-shaped words are kept for the decode
 * pass, decoder/tool names and their options build the context. */
static void guard_norm_note_word(guard_norm_state *st, const char *w, size_t wl)
{
    const char *base = strrchr(w, '/');

    base = base ? base + 1 : w;

    if (st->ntok < GUARD_DEC_MAX_TOKENS && guard_token_shape(w, wl)) {
        memcpy(st->tok[st->ntok], w, wl);
        st->toklen[st->ntok] = wl;
        st->ntok++;
    }

    /* An interpreter's inline-code option follows its name within three
     * words (php -d x=1 -r …). */
    if (st->interp_words > 0) {
        st->interp_words--;
        if (guard_is_inline_code_flag(w)) {
            st->ctx |= GUARD_DEC_INTERP;
            st->interp_words = 0;
        }
    }

    /* openssl enc -d -base64 / openssl base64 -d: the base64 option and
     * the decrypt option may appear in either order. */
    if (st->openssl_seen) {
        if (strcmp(w, "-d") == 0 || strcmp(w, "--decrypt") == 0) {
            st->openssl_dec = 1;
        } else if (strcmp(w, "-base64") == 0 || strcmp(w, "-a") == 0 ||
                   strcmp(base, "base64") == 0) {
            st->openssl_b64 = 1;
        }
        if (st->openssl_dec && st->openssl_b64) {
            st->ctx |= GUARD_DEC_B64;
        }
    }

    /* The option word right after a decoder name decides the format. */
    if (wl > 0 && w[0] == '-' && st->prev_tool != GUARD_TOOL_NONE) {
        if (st->prev_tool == GUARD_TOOL_B64 && guard_is_decode_flag(w)) {
            st->ctx |= GUARD_DEC_B64;
        } else if (st->prev_tool == GUARD_TOOL_B32 && guard_is_decode_flag(w)) {
            st->ctx |= GUARD_DEC_B32;
        } else if (st->prev_tool == GUARD_TOOL_XXD && guard_is_xxd_reverse(w)) {
            st->ctx |= GUARD_DEC_HEX;
        }
        st->prev_tool = GUARD_TOOL_NONE;
        return;
    }

    st->prev_tool = GUARD_TOOL_NONE;
    if (strcmp(base, "base64") == 0) {
        st->prev_tool = GUARD_TOOL_B64;
    } else if (strcmp(base, "base32") == 0) {
        st->prev_tool = GUARD_TOOL_B32;
    } else if (strcmp(base, "xxd") == 0) {
        st->prev_tool = GUARD_TOOL_XXD;
    } else if (strcmp(base, "rev") == 0) {
        st->ctx |= GUARD_DEC_REV;
    } else if (strcmp(base, "openssl") == 0) {
        st->openssl_seen = 1;
    } else if (guard_is_interpreter(base)) {
        st->interp_words = 3;
    }
}

/* Shell-faithful ordering of one component's matches.  Shells present
 * pathname expansion in lexical order (POSIX); readdir(3) order is a
 * filesystem implementation detail (ext4 returns hash order), so
 * without an explicit sort the expanded word — and with it the
 * normalized match subject and the rule-tester output — would differ
 * between machines for the same command.  Byte order (strcmp, not
 * strcoll) keeps the result locale-independent and therefore
 * deterministic everywhere. */
static int guard_glob_path_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

/* Expand one absolute path word that contains glob metacharacters the
 * way the executing shell would: every wildcard component is resolved
 * against the filesystem, so /b?n/c?t becomes /bin/cat and the rules
 * see the path that actually runs.  Bounds keep the cost at
 * microseconds; when any bound is exceeded, or a wildcard component
 * has no match (the shell then keeps the literal pattern), the word is
 * left untouched.  Multiple matches expand to space-joined paths in
 * lexical order — that is what the shell would execute. */
static void guard_normalize_glob_word(smart_str *word)
{
    char path[GUARD_GLOB_MAX_WORD];
    char cands[GUARD_GLOB_MAX_CANDS][GUARD_GLOB_MAX_WORD];
    char next[GUARD_GLOB_MAX_CANDS][GUARD_GLOB_MAX_WORD];
    int  ncand = 1;
    int  wildcard_components = 0;
    const char *p;
    size_t len;
    int  i;

    if (!word->s) {
        return;
    }
    len = ZSTR_LEN(word->s);
    if (len == 0 || len >= sizeof(path)) {
        return;
    }
    memcpy(path, ZSTR_VAL(word->s), len);
    path[len] = '\0';
    if (path[0] != '/' || path[len - 1] == '/') {
        return;                    /* only absolute, no trailing slash */
    }
    if (strstr(path, "//") != NULL) {
        return;
    }

    cands[0][0] = '/';
    cands[0][1] = '\0';

    p = path + 1;
    while (*p) {
        const char *pe = p;
        size_t clen;
        char comp[GUARD_GLOB_MAX_WORD];
        int  nnext = 0;

        while (*pe && *pe != '/') {
            pe++;
        }
        clen = (size_t)(pe - p);
        if (clen == 0 || clen >= sizeof(comp)) {
            return;                /* keep the literal word */
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        p = (*pe == '/') ? pe + 1 : pe;

        if (strpbrk(comp, "?*[") == NULL) {
            /* plain component: extend every candidate path */
            for (i = 0; i < ncand; i++) {
                size_t cl = strlen(cands[i]);
                int root = (cl == 1 && cands[i][0] == '/');
                if (cl + clen + 2 >= GUARD_GLOB_MAX_WORD) {
                    return;
                }
                if (!root) {
                    cands[i][cl++] = '/';
                }
                memcpy(cands[i] + cl, comp, clen + 1);
            }
            continue;
        }

        if (++wildcard_components > GUARD_GLOB_MAX_WILDCARD) {
            return;
        }

        for (i = 0; i < ncand; i++) {
            DIR *d = opendir(cands[i]);
            struct dirent *de;
            int scanned = 0;

            if (!d) {
                continue;          /* unreadable dir: no matches from it */
            }
            while ((de = readdir(d)) != NULL) {
                int wn;
                if (++scanned > GUARD_GLOB_MAX_DIRENTS) {
                    closedir(d);
                    return;        /* too many entries: keep the literal */
                }
                if (de->d_name[0] == '.' &&
                    (de->d_name[1] == '\0' ||
                     (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
                    continue;      /* shells never glob . and .. */
                }
                if (fnmatch(comp, de->d_name, FNM_PERIOD) != 0) {
                    continue;
                }
                if (nnext >= GUARD_GLOB_MAX_CANDS) {
                    closedir(d);
                    return;        /* too many matches: keep the literal */
                }
                wn = snprintf(next[nnext], GUARD_GLOB_MAX_WORD, "%s/%s",
                               (cands[i][1] == '\0') ? "" : cands[i],
                               de->d_name);
                if (wn < 0 || wn >= GUARD_GLOB_MAX_WORD) {
                    closedir(d);
                    return;
                }
                nnext++;
            }
            closedir(d);
        }
        if (nnext == 0) {
            return;                /* no match: the shell keeps the literal */
        }
        /* Shells sort pathname expansion; sort each component's matches
         * (full accumulated paths) so the final word is deterministic
         * across filesystems and locales. */
        qsort(next, (size_t)nnext, GUARD_GLOB_MAX_WORD,
              guard_glob_path_cmp);
        memcpy(cands, next, sizeof(cands));
        ncand = nnext;
    }

    /* Replace the word: single match in place, several matches
     * space-joined (what the shell would execute). */
    {
        smart_str rep = {0};
        for (i = 0; i < ncand; i++) {
            if (i > 0) {
                smart_str_appendc(&rep, ' ');
            }
            smart_str_appends(&rep, cands[i]);
        }
        smart_str_0(&rep);
        if (rep.s) {
            if (word->s) {
                zend_string_release(word->s);
            }
            word->s = rep.s;
        }
    }
}

static void guard_append_shell_normalized(smart_str *out,
                                          const char *s, size_t len)
{
    int sq = 0, dq = 0;
    int ansi = 0;   /* inside $'...' ANSI-C quoting */
    smart_str word = {0};
    int word_glob = 0;      /* current word has unquoted ? * or [        */
    guard_norm_state st;

    memset(&st, 0, sizeof(st));

#define GUARD_NORM_PUTC(ch, glob) do { \
        char _c = (char)(ch); \
        smart_str_appendc(&word, _c); \
        if ((glob) && (_c == '?' || _c == '*' || _c == '[')) { \
            word_glob = 1; \
        } \
    } while (0)

#define GUARD_NORM_FLUSH() do { \
        const char *_w; \
        size_t _wl; \
        if (word.s && ZSTR_LEN(word.s) > 0) { \
            if (word_glob) { \
                guard_normalize_glob_word(&word); \
            } \
            /* terminate so strrchr/strcmp below see a C string */ \
            smart_str_0(&word); \
            _w = word.s ? ZSTR_VAL(word.s) : ""; \
            _wl = word.s ? ZSTR_LEN(word.s) : 0; \
            /* decoder context + token collection: see guard_norm_note_word; \
             * the pipe/semicolon separators flush words, so "x|base64" and \
             * "x | base64" both register the decoder */ \
            guard_norm_note_word(&st, _w, _wl); \
            smart_str_appendl(out, _w, _wl); \
        } \
        if (word.s) { \
            smart_str_free(&word); \
        } \
        word_glob = 0; \
    } while (0)

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        /* decode ANSI-C quoting ($'...') the way bash/ksh do
         * before the command is actually executed.  Previously the token
         * was left verbatim, so $'c\x61t' never matched a block rule on
         * "cat" while the shell still ran cat.  dash (no ANSI-C support)
         * would have executed the literal text, so decoding it here is
         * over-normalization for dash and therefore fail-safe. */
        if (ansi) {
            if (c == '\'') {
                ansi = 0;
                continue;
            }
            if (c == '\\' && i + 1 < len) {
                unsigned char n = (unsigned char)s[++i];
                if (n == 'x' && i + 2 < len &&
                    isxdigit((unsigned char)s[i + 1]) &&
                    isxdigit((unsigned char)s[i + 2])) {
                    char h[3] = { s[i + 1], s[i + 2], 0 };
                    GUARD_NORM_PUTC((char)strtoul(h, NULL, 16), 0);
                    i += 2;
                } else if (n >= '0' && n <= '7') {
                    unsigned int v = n - '0';
                    int digits = 1;
                    while (digits < 3 && i + 1 < len &&
                           s[i + 1] >= '0' && s[i + 1] <= '7') {
                        v = v * 8 + (unsigned)(s[++i] - '0');
                        digits++;
                    }
                    GUARD_NORM_PUTC((char)v, 0);
                } else if (n == 'n' || n == 'r' || n == 't') {
                    GUARD_NORM_FLUSH();   /* shell whitespace */
                    smart_str_appendc(out, ' ');
                } else if (n == '\\' || n == '\'' || n == '"') {
                    GUARD_NORM_PUTC((char)n, 0);
                } else if (n == 'a' || n == 'b' || n == 'e' || n == 'E' ||
                           n == 'f' || n == 'v') {
                    /* control chars: match POSIX [[:cntrl:]] rules */
                    static const unsigned char ctl[] = {
                        ['a'] = 0x07, ['b'] = 0x08, ['e'] = 0x1b,
                        ['E'] = 0x1b, ['f'] = 0x0c, ['v'] = 0x0b
                    };
                    GUARD_NORM_PUTC((char)ctl[n], 0);
                } else {
                    /* unknown escape: bash keeps backslash and char */
                    GUARD_NORM_PUTC('\\', 0);
                    GUARD_NORM_PUTC((char)n, 0);
                }
                continue;
            }
            if (c == '\n' || c == '\r' || c == '\t') {
                GUARD_NORM_FLUSH();
                smart_str_appendc(out, ' ');
                continue;
            }
            GUARD_NORM_PUTC((char)c, 0);
            continue;
        }

        if (c == '\\' && !sq && i + 1 < len) {
            unsigned char n = (unsigned char)s[++i];
            if (n == 'x' && i + 2 < len &&
                isxdigit((unsigned char)s[i + 1]) &&
                isxdigit((unsigned char)s[i + 2])) {
                char h[3] = { s[i + 1], s[i + 2], 0 };
                /* a backslash-escaped char is literal for the shell:
                 * never a glob metacharacter */
                GUARD_NORM_PUTC((char)strtoul(h, NULL, 16), 0);
                i += 2;
                continue;
            }
            if (n >= '0' && n <= '7') {
                unsigned int v = n - '0';
                int digits = 1;
                while (digits < 3 && i + 1 < len &&
                       s[i + 1] >= '0' && s[i + 1] <= '7') {
                    v = v * 8 + (unsigned)(s[++i] - '0');
                    digits++;
                }
                GUARD_NORM_PUTC((char)v, 0);
                continue;
            }
            GUARD_NORM_PUTC((char)n, 0);
            continue;
        }

        if (c == '\'' && !dq) { sq = !sq; continue; }
        if (c == '"'  && !sq) { dq = !dq; continue; }

        /* $' opens ANSI-C quoting outside any other quotes.
         * Inside double or single quotes bash keeps $'...' literal, so
         * leave it untouched there. */
        if (!sq && !dq && c == '$' && i + 1 < len && s[i + 1] == '\'') {
            ansi = 1;
            i++;
            continue;
        }

        if (!sq && c == '$') {
            if (i + 6 <= len && memcmp(s + i, "${IFS}", 6) == 0) {
                GUARD_NORM_FLUSH();
                smart_str_appendc(out, ' ');
                i += 5;
                continue;
            }
            if (i + 4 <= len && memcmp(s + i, "$IFS", 4) == 0) {
                char next = (i + 4 < len) ? s[i + 4] : 0;
                if (!isalnum((unsigned char)next) && next != '_') {
                    GUARD_NORM_FLUSH();
                    smart_str_appendc(out, ' ');
                    i += 3;
                    continue;
                }
            }
        }

        if (!sq && (c == '\n' || c == '\r' || c == '\t')) {
            GUARD_NORM_FLUSH();
            smart_str_appendc(out, ' ');
            continue;
        }

        /* Word breaks at unquoted shell control characters, so
         * "x|base64" separates the pipe from the decoder the same way
         * "x | base64" does (the characters themselves are emitted
         * verbatim — the normalized text is unchanged). */
        if (!sq && !dq && (c == '|' || c == '&' || c == ';' ||
                           c == '(' || c == ')' || c == '<' || c == '>' ||
                           c == '`')) {
            GUARD_NORM_FLUSH();
            smart_str_appendc(out, (char)c);
            continue;
        }

        /* Unquoted space ends the current word (quotes keep it inside
         * the word); the space itself is emitted verbatim. */
        if (!sq && !dq && c == ' ') {
            GUARD_NORM_FLUSH();
            smart_str_appendc(out, (char)c);
            continue;
        }

        GUARD_NORM_PUTC((char)c, !sq && !dq);
    }

    GUARD_NORM_FLUSH();

#undef GUARD_NORM_FLUSH
#undef GUARD_NORM_PUTC

    /* Encoded payloads (see the block comment above): only when the
     * command chain contains a decoder, interpreter or rev. */
    if (st.ctx & (GUARD_DEC_B64 | GUARD_DEC_B32 | GUARD_DEC_HEX |
                  GUARD_DEC_REV | GUARD_DEC_INTERP)) {
        guard_decode_ctx dc;

        dc.out    = out;
        dc.ctx    = st.ctx;
        dc.depth  = 0;
        dc.budget = GUARD_DEC_BUDGET;
        guard_decode_pass(&dc, st.tok, st.toklen, st.ntok, s, len);
    }
}

/* Bounded rendering of array arguments so proc_open(['/bin/sh','-c',$cmd])
 * and pcntl_exec argv become visible to rules. Depth and element caps
 * prevent reintroducing unbounded capture.
 *
 * String-keyed elements render as "key=value" so the environment maps of
 * proc_open($cmd, $spec, $pipes, $cwd, ['LD_PRELOAD' => $evil]) and
 * pcntl_exec() become visible to rules and to the log: previously only the
 * values were shown, so the LD_PRELOAD/LD_LIBRARY_PATH variable NAME lived
 * in the key and was never matchable.  Numeric keys (argv-style) keep the
 * plain value. */
static void guard_append_array_summary(smart_str *out, HashTable *ht, int depth)
{
    if (depth > 1 || zend_hash_num_elements(ht) == 0) {
        smart_str_appendl(out, "<array>", 7);
        return;
    }
    smart_str_appendc(out, '[');
    int n = 0;
    zend_string *k;
    zval *el;
    ZEND_HASH_FOREACH_STR_KEY_VAL(ht, k, el) {
        if (n > 0) smart_str_appendl(out, " ", 1);
        if (n >= 8) {
            smart_str_appendl(out, "...", 3);
            break;
        }
        ZVAL_DEREF(el);
        if (k) {
            smart_str_append(out, k);
            smart_str_appendc(out, '=');
        }
        switch (Z_TYPE_P(el)) {
            case IS_STRING:
                smart_str_append(out, Z_STR_P(el));
                break;
            case IS_LONG:
                smart_str_append_long(out, Z_LVAL_P(el));
                break;
            case IS_ARRAY:
                guard_append_array_summary(out, Z_ARRVAL_P(el), depth + 1);
                break;
            default:
                smart_str_appendl(out, "<value>", 7);
                break;
        }
        n++;
    } ZEND_HASH_FOREACH_END();
    smart_str_appendc(out, ']');
}

static void guard_hook_generic(
    INTERNAL_FUNCTION_PARAMETERS,
    const char *func_name,
    zif_handler orig_handler,
    int logonly
)
{
    if (GUARD_G(mode) == GUARD_MODE_DISABLED ||
        GUARD_G(mode) == GUARD_MODE_NONE) {
        orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* Log-only hooks (error_log visibility): when disabled they cost one
     * boolean check and nothing else.  When enabled the call is recorded
     * but never blocked and never rule-checked. */
    if (logonly && !GUARD_G(error_log_hook)) {
        orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    smart_str args = {0};
    uint32_t argc = ZEND_CALL_NUM_ARGS(execute_data);

    for (uint32_t i = 0; i < argc; i++) {
        if (i > 0) {
            smart_str_appendl(&args, ", ", 2);
        }

        zval *arg = ZEND_CALL_ARG(execute_data, i + 1);
        ZVAL_DEREF(arg);

        switch (Z_TYPE_P(arg)) {
            case IS_STRING:
                smart_str_append(&args, Z_STR_P(arg));
                break;
            case IS_LONG:
                smart_str_append_long(&args, Z_LVAL_P(arg));
                break;
            case IS_DOUBLE:
                guard_append_double(&args, Z_DVAL_P(arg),
                                       (int) PG(serialize_precision), 1);
                break;
            case IS_TRUE:
                smart_str_appendl(&args, "true", 4);
                break;
            case IS_FALSE:
                smart_str_appendl(&args, "false", 5);
                break;
            case IS_NULL:
                smart_str_appendl(&args, "null", 4);
                break;
            case IS_ARRAY:
                guard_append_array_summary(&args, Z_ARRVAL_P(arg), 0);
                break;
            case IS_OBJECT:
                smart_str_appendl(&args, "<object>", 8);
                break;
            case IS_REFERENCE:
                smart_str_appendl(&args, "<reference>", 11);
                break;
            default:
                smart_str_appendl(&args, "<value>", 7);
                break;
        }
    }

    smart_str_0(&args);
    const char *args_str = args.s ? ZSTR_VAL(args.s) : "";

    /* bound the string that is regex-matched, shell-normalized
     * and logged.  In blocking modes an oversize capture fails closed. */
    int oversized = 0;
    char *capped = NULL;
    if (args.s && guard_args_oversize(ZSTR_LEN(args.s))) {
        oversized = 1;
        capped = guard_cap_args(ZSTR_VAL(args.s), ZSTR_LEN(args.s), NULL);
        if (capped) {
            args_str = capped;
        }
    }

    if (logonly) {
        /* Visibility only: record the call and pass it through untouched.
         * The call is still classified (whitelist / matched rule) so the
         * LOG line explains why it passed; the verdict is discarded — a
         * log-only hook never blocks, in any mode. */
        char *rule = NULL;
        guard_match_ctx ctx;
        guard_ctx_init(&ctx, execute_data, NULL);
        guard_check_block(func_name, args_str, &rule, &ctx);
        guard_write_log(GUARD_G(log_file), "LOG", rule, func_name,
                        args_str, execute_data, NULL, 0);
        if (rule) {
            free(rule);
        }
        if (args.s) {
            zend_string_release(args.s);
        }
        if (capped) {
            free(capped);
        }
        orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* One call context per hook invocation: shared by the raw-args and
     * shell-normalized checks so headers/backtrace are built once. */
    guard_match_ctx ctx;
    guard_ctx_init(&ctx, execute_data, NULL);

    /* rule text is a malloc'd copy owned by this caller. */
    char *rule = NULL;
    int block = guard_check_block(func_name, args_str, &rule, &ctx);

    /* Shell normalization exists only to defeat obfuscation for the rule
     * engine.  In log mode nothing is ever blocked (the normalized copy
     * would be discarded) and in block_all mode rules are never evaluated
     * at all, so the pass is skipped outside block_pattern. */
    if (!block && args.s && guard_is_shell_func(func_name) &&
        GUARD_G(mode) == GUARD_MODE_BLOCK_PATTERN) {
        smart_str norm = {0};
        guard_append_shell_normalized(&norm, args_str, strlen(args_str));
        smart_str_0(&norm);

        if (norm.s && ZSTR_LEN(norm.s) > 0) {
            char *rule2 = NULL;
            block = guard_check_block(func_name, ZSTR_VAL(norm.s), &rule2, &ctx);
            if (block) {
                if (rule) {
                    free(rule);
                }
                rule = rule2;            /* take ownership */
            } else if (rule2) {
                free(rule2);
            }
        }
        if (norm.s) {
            zend_string_release(norm.s);
        }
    }

    if (GUARD_G(mode) == GUARD_MODE_LOG) {
        block = 0;
    }

    /* fail closed on oversize captures in blocking modes.  A
     * rule cannot be evaluated reliably against input beyond the cap, so
     * the call is blocked instead of being allowed unanalyzed. */
    if (!block && oversized &&
        GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(mode) != GUARD_MODE_NONE) {
        block = 1;
        free(rule);
        rule = strdup("(oversize_args)");
    }

    const char *action = block ? "BLOCK" : "LOG";

    guard_write_log(GUARD_G(log_file), action, rule,
                       func_name, args_str, execute_data, NULL, 0);

    if (!block && rule && *rule &&
        GUARD_G(mode) == GUARD_MODE_BLOCK_PATTERN &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           func_name, args_str, execute_data, NULL, 0);
    }

    if (args.s) {
        zend_string_release(args.s);
    }
    if (capped) {
        free(capped);
    }

    if (block) {
        zend_throw_error(NULL,
            "guard: %s() blocked by rule '%s'",
            func_name, (rule && *rule) ? rule : "(block)");
        if (rule) {
            free(rule);
        }
        RETURN_THROWS();
    }

    if (rule) {
        free(rule);
    }

    orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

#define DEFINE_HOOK(name, idx) \
    static void hook_##name(INTERNAL_FUNCTION_PARAMETERS) { \
        guard_hook_generic(INTERNAL_FUNCTION_PARAM_PASSTHRU, \
                              #name, orig_handlers[idx], 0); \
    }

/* --------------------------------------------------------------------- */
/* Log-only include/require visibility (guard.include_hook=1)             */
/* --------------------------------------------------------------------- */

/* zend_file_handle::filename became zend_string * in PHP 8.1. */
static const char *guard_fh_filename(zend_file_handle *fh)
{
#if PHP_VERSION_ID >= 80100
    return fh->filename ? ZSTR_VAL(fh->filename) : NULL;
#else
    return fh->filename;
#endif
}

static zend_op_array *(*orig_compile_file)(zend_file_handle *, int) = NULL;

/* --------------------------------------------------------------------- */
/* guard.include_filter — opt-in prefix/wrapper prefilter for the         */
/* include/require visibility hook.                                       */
/*                                                                       */
/* Framework apps include hundreds of files per request; with the filter */
/* set, every path that does not START with one of the configured        */
/* prefixes (or, for the special "://" entry, contain a stream wrapper)  */
/* skips the indicator scan, the include-rule evaluation and the log     */
/* write — a handful of strncmp calls instead of the full hook body.     */
/* Empty (default): previous behaviour, every path is checked.          */
/* Parsed once at MINIT into this process-wide read-only table (INI is  */
/* PHP_INI_SYSTEM, so it cannot change after MINIT; ZTS threads only    */
/* ever read it).                                                        */
/* --------------------------------------------------------------------- */
#define GUARD_INCLUDE_FILTER_MAX 32

typedef struct {
    char  *prefix;       /* malloc'd path/wrapper prefix, no trailing slash trimming */
    size_t len;
    int    any_wrapper;  /* entry was "://" — match any "scheme://" anywhere */
} guard_include_filter_entry;

static guard_include_filter_entry
    guard_include_filters[GUARD_INCLUDE_FILTER_MAX];
static int guard_include_filter_count = 0;

static void guard_include_filter_free(void)
{
    for (int i = 0; i < guard_include_filter_count; i++) {
        free(guard_include_filters[i].prefix);
        guard_include_filters[i].prefix = NULL;
    }
    guard_include_filter_count = 0;
}

static void guard_include_filter_parse(const char *spec)
{
    guard_include_filter_free();
    if (!spec || !*spec) {
        return;
    }

    const char *p = spec;
    while (*p && guard_include_filter_count < GUARD_INCLUDE_FILTER_MAX) {
        /* skip separators and whitespace */
        while (*p == ',' || *p == ' ' || *p == '\t') {
            p++;
        }
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') {
            p++;
        }
        size_t elen = (size_t)(p - start);
        if (elen == 0) {
            continue;
        }

        guard_include_filter_entry *e =
            &guard_include_filters[guard_include_filter_count];
        e->any_wrapper = 0;
        if (elen == 3 && memcmp(start, "://", 3) == 0) {
            /* match any stream wrapper: php://, data://, phar://, http:// … */
            e->any_wrapper = 1;
            e->prefix = NULL;
            e->len = 0;
            guard_include_filter_count++;
            continue;
        }
        e->prefix = malloc(elen + 1);
        if (!e->prefix) {
            return;
        }
        memcpy(e->prefix, start, elen);
        e->prefix[elen] = '\0';
        e->len = elen;
        guard_include_filter_count++;
    }

    if (*p) {
        php_error_docref(NULL, E_WARNING,
            "guard: include_filter accepts at most %d entries; extra "
            "entries ignored", GUARD_INCLUDE_FILTER_MAX);
    }
}

/* Non-zero when the path is eligible for the include hook (matches a
 * configured prefix or, for any_wrapper entries, contains "://"). */
static int guard_include_filter_match(const char *path)
{
    for (int i = 0; i < guard_include_filter_count; i++) {
        const guard_include_filter_entry *e = &guard_include_filters[i];
        if (e->any_wrapper) {
            if (strstr(path, "://") != NULL) {
                return 1;
            }
        } else if (strncmp(path, e->prefix, e->len) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Built-in suspicious-path indicators for include/require.  Cheap strstr
 * prefilter: a scheme marker (php://, data://, phar://, zip://, http:// …)
 * or a short-lived filesystem location commonly used to stage webshells.
 * When include rules exist the full rule set also runs; without include
 * rules the indicator alone is logged (rule text "(<indicator>)"). */
static const char *guard_include_indicators[] = {
    "://",       /* php://input, php://filter, data://, phar://, zip://, http:// ... */
    "/tmp/",
    "/dev/shm",
    "/proc/",
};
#define GUARD_INCLUDE_INDICATORS     (sizeof(guard_include_indicators) / sizeof(guard_include_indicators[0]))

static const char *guard_include_indicator(const char *path)
{
    for (size_t i = 0; i < GUARD_INCLUDE_INDICATORS; i++) {
        if (strstr(path, guard_include_indicators[i]) != NULL) {
            return guard_include_indicators[i];
        }
    }
    return NULL;
}

/* Evaluate the rules named "include" against the included path.
 * Returns a malloc'd copy of the matched rule text (caller frees), or
 * NULL when no include rule matches.  Log-only by construction: this is
 * never used for a block decision. */
static char *guard_include_rule_match(const char *path,
                                      guard_match_ctx *ctx)
{
    GUARD_LOCK();
    for (int i = 0; i < rules_count; i++) {
        guard_rule *r = &rules[i];
        if (strcmp(r->function_name, "include") != 0) {
            continue;
        }
        if (guard_rule_matches(r, path, ctx)) {
            char *copy = strdup(r->pattern ? r->pattern : "");
            GUARD_UNLOCK();
            return copy;
        }
    }
    GUARD_UNLOCK();
    return NULL;
}

/* The "file" column for an include log line: the file doing the include,
 * walked from the executor (the include opcode runs in the includer's
 * frame).  NULL for the primary script, where the included path itself
 * is used. */
static const char *guard_includer_file(void)
{
    zend_execute_data *ex = EG(current_execute_data);
    while (ex) {
        if (ex->func && ex->func->type == ZEND_USER_FUNCTION &&
            ex->func->op_array.filename) {
            return ZSTR_VAL(ex->func->op_array.filename);
        }
        ex = ex->prev_execute_data;
    }
    return NULL;
}

static zend_op_array *guard_compile_file(zend_file_handle *handle, int type)
{
    if (!GUARD_G(include_hook) || GUARD_G(mode) == GUARD_MODE_NONE) {
        return orig_compile_file(handle, type);
    }

    const char *fn = guard_fh_filename(handle);
    if (fn && *fn) {
        /* guard.include_filter fast prefilter: when configured, only
         * paths matching one of its prefixes (or containing a stream
         * wrapper, for "://") reach the indicator scan, the include
         * rules and the log — framework autoload paths are skipped for
         * the price of a few strncmp calls.  Empty filter = previous
         * behaviour (everything is checked). */
        if (guard_include_filter_count > 0 &&
            !guard_include_filter_match(fn)) {
            return orig_compile_file(handle, type);
        }

        const char *indicator = guard_include_indicator(fn);
        const char *alt_file = guard_includer_file();
        char *rule = NULL;

        if (atomic_load_explicit(&guard_include_rules_present,
                                 memory_order_relaxed)) {
            guard_match_ctx ctx;
            guard_ctx_init(&ctx, NULL, alt_file ? alt_file : fn);
            rule = guard_include_rule_match(fn, &ctx);
        }

        /* Log-only visibility: the indicator, a matching include rule,
         * or both when rules are present. */
        if (indicator || rule) {
            char rulebuf[64];
            const char *rule_str;
            if (rule) {
                rule_str = rule;
            } else {
                snprintf(rulebuf, sizeof(rulebuf), "(include_indicator:%s)",
                         indicator);
                rule_str = rulebuf;
            }
            guard_write_log(GUARD_G(log_file), "LOG", rule_str, "include",
                            fn, NULL, alt_file, 0);
        }
        if (rule) {
            free(rule);
        }
    }

    return orig_compile_file(handle, type);
}

/* Log-only hook: error_log() visibility (guard.error_log_hook=1). */
static void hook_error_log(INTERNAL_FUNCTION_PARAMETERS)
{
    guard_hook_generic(INTERNAL_FUNCTION_PARAM_PASSTHRU, "error_log",
                      orig_handlers[GUARD_HOOK_ERROR_LOG], 1);
}

/* pcntl_fork(): a transparent pass-through with one side effect.  A child
 * created mid-request inherits a copy of the parent's request-scoped LOG
 * buffer (guard.log_buffer=1); without the reset below BOTH processes
 * would flush the pre-fork lines at their own shutdown and every buffered
 * LOG row logged before the fork would appear twice in the log.  The
 * parent keeps and flushes its copy; the child (fork() returned 0)
 * starts with an empty buffer.  No rule evaluation, no log line — the
 * hook is invisible to the policy. */
static void hook_pcntl_fork(INTERNAL_FUNCTION_PARAMETERS)
{
    orig_handlers[GUARD_HOOK_PCNTL_FORK](INTERNAL_FUNCTION_PARAM_PASSTHRU);
    if (Z_TYPE_P(return_value) == IS_LONG && Z_LVAL_P(return_value) == 0) {
        guard_log_buffer_reset();
    }
}

DEFINE_HOOK(exec,         GUARD_HOOK_EXEC)
DEFINE_HOOK(system,       GUARD_HOOK_SYSTEM)
DEFINE_HOOK(shell_exec,   GUARD_HOOK_SHELL_EXEC)
DEFINE_HOOK(passthru,     GUARD_HOOK_PASSTHRU)
DEFINE_HOOK(proc_open,    GUARD_HOOK_PROC_OPEN)
DEFINE_HOOK(popen,        GUARD_HOOK_POPEN)
DEFINE_HOOK(pcntl_exec,   GUARD_HOOK_PCNTL_EXEC)
DEFINE_HOOK(putenv,       GUARD_HOOK_PUTENV)
DEFINE_HOOK(dl,           GUARD_HOOK_DL)
DEFINE_HOOK(assert,       GUARD_HOOK_ASSERT)
DEFINE_HOOK(mail,         GUARD_HOOK_MAIL)
DEFINE_HOOK(mb_send_mail, GUARD_HOOK_MB_SEND_MAIL)
/* imap_open() exists only when the imap extension is loaded; like
 * mb_send_mail() it may register after guard, so RINIT retries its slot
 * until the function appears.  The mailbox argument is the RCE vector
 * (CVE-2018-19518: c-client passes it to rsh/ssh), so the stringified
 * argument is what rules match on. */
DEFINE_HOOK(imap_open, GUARD_HOOK_IMAP_OPEN)

/* Shared hook table (MINIT installs, RINIT retries late-loading slots,
 * MSHUTDOWN restores).  pcntl_fork is last: it is transparent for the
 * policy (no rule evaluation, no log line) and only resets the child's
 * inherited LOG buffer. */
static const char *const guard_hook_names[GUARD_HOOK_COUNT] = {
    "exec","system","shell_exec","passthru","proc_open",
    "popen","pcntl_exec","putenv","dl","assert","mail","mb_send_mail",
    "error_log","imap_open","pcntl_fork"
};
static zif_handler guard_hook_fns[GUARD_HOOK_COUNT] = {
    hook_exec, hook_system, hook_shell_exec, hook_passthru, hook_proc_open,
    hook_popen, hook_pcntl_exec, hook_putenv, hook_dl, hook_assert,
    hook_mail, hook_mb_send_mail, hook_error_log, hook_imap_open,
    hook_pcntl_fork
};

/* Hook one internal function by name. Returns 1 when the hook was
 * installed, 0 when the function is absent (e.g. mb_send_mail before the
 * mbstring module is loaded) or not an internal function. */
static int guard_hook_function(const char *name, zif_handler hook,
                               int slot)
{
    zend_function *func = zend_hash_str_find_ptr(CG(function_table),
                                                 name, strlen(name));
    if (!func || func->type != ZEND_INTERNAL_FUNCTION) {
        return 0;
    }
    orig_handlers[slot] = func->internal_function.handler;
    hooked_names[slot]  = name;
    func->internal_function.handler = hook;
    return 1;
}

#if PHP_VERSION_ID < 80000
static zend_op_array *guard_compile_string(zval *source_string, char *filename)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) {
        return orig_compile_string(source_string, filename);
    }

    zend_string *str = zval_get_string(source_string);
    const char  *src = str ? ZSTR_VAL(str) : "";
    const char  *fname = filename ? filename : "(eval)";

    /* bound the eval source that is regex-matched and logged;
     * fail closed on oversize input in blocking modes. */
    int oversized = 0;
    char *capped = NULL;
    if (str && guard_args_oversize(ZSTR_LEN(str))) {
        oversized = 1;
        capped = guard_cap_args(src, ZSTR_LEN(str), NULL);
        if (capped) {
            src = capped;
        }
    }

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    /* rule text is a malloc'd copy owned by this caller. */
    char *rule = NULL;
    int block = guard_check_block("eval", src, &rule, &ctx);
    if (!block && oversized && GUARD_G(mode) != GUARD_MODE_LOG) {
        block = 1;
        free(rule);
        rule = strdup("(oversize_args)");
    }
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }
    if (str) zend_string_release(str);
    if (capped) free(capped);

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        if (rule) free(rule);
        return NULL;
    }
    if (rule) free(rule);
    return orig_compile_string(source_string, filename);
}
#elif PHP_VERSION_ID < 80200
static zend_op_array *guard_compile_string(zend_string *source_string,
                                               const char *filename)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) {
        return orig_compile_string(source_string, filename);
    }

    const char *src   = ZSTR_VAL(source_string);
    const char *fname = filename ? filename : "(eval)";

    /* bound the eval source that is regex-matched and logged;
     * fail closed on oversize input in blocking modes. */
    int oversized = 0;
    char *capped = NULL;
    if (guard_args_oversize(ZSTR_LEN(source_string))) {
        oversized = 1;
        capped = guard_cap_args(src, ZSTR_LEN(source_string), NULL);
        if (capped) {
            src = capped;
        }
    }

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    /* rule text is a malloc'd copy owned by this caller. */
    char *rule = NULL;
    int block = guard_check_block("eval", src, &rule, &ctx);
    if (!block && oversized && GUARD_G(mode) != GUARD_MODE_LOG) {
        block = 1;
        free(rule);
        rule = strdup("(oversize_args)");
    }
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }

    if (capped) free(capped);

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        if (rule) free(rule);
        return NULL;
    }
    if (rule) free(rule);
    return orig_compile_string(source_string, filename);
}
#else
static zend_op_array *guard_compile_string(zend_string *source_string,
                                               const char *filename,
                                               zend_compile_position position)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) {
        return orig_compile_string(source_string, filename, position);
    }

    const char *src   = ZSTR_VAL(source_string);
    const char *fname = filename ? filename : "(eval)";

    /* bound the eval source that is regex-matched and logged;
     * fail closed on oversize input in blocking modes. */
    int oversized = 0;
    char *capped = NULL;
    if (guard_args_oversize(ZSTR_LEN(source_string))) {
        oversized = 1;
        capped = guard_cap_args(src, ZSTR_LEN(source_string), NULL);
        if (capped) {
            src = capped;
        }
    }

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    /* rule text is a malloc'd copy owned by this caller. */
    char *rule = NULL;
    int block = guard_check_block("eval", src, &rule, &ctx);
    if (!block && oversized && GUARD_G(mode) != GUARD_MODE_LOG) {
        block = 1;
        free(rule);
        rule = strdup("(oversize_args)");
    }
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }

    if (capped) free(capped);

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        if (rule) free(rule);
        return NULL;
    }
    if (rule) free(rule);
    return orig_compile_string(source_string, filename, position);
}
#endif

static zend_long guard_mono_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (zend_long)ts.tv_sec;
}

/* Remember the mtime of both policy files (plain stat(), the call the
 * RINIT check uses, so the two can never disagree).  A file that cannot
 * be stat'ed is recorded as 0: the first check that sees it re-loads. */
static void guard_record_policy_mtimes(void)
{
    struct stat st;
    const char *p;

    p = GUARD_G(rules_file);
    atomic_store(&guard_last_rules_mtime,
                 (p && *p && stat(p, &st) == 0) ? (long long)st.st_mtime : 0);
    p = GUARD_G(whitelist_file);
    atomic_store(&guard_last_whitelist_mtime,
                 (p && *p && stat(p, &st) == 0) ? (long long)st.st_mtime : 0);
}

/* The one load path for rules + whitelist.  The mtimes are recorded
 * BEFORE the load and the reload-check clock is restarted after it:
 *   - a change racing the load is seen again by the next check (one
 *     redundant reload — the fail-safe direction);
 *   - the first RINIT after MINIT no longer re-loads a rules file that
 *     was just read (every rule warning used to be printed twice at
 *     startup: "PHP Startup" and "PHP Request Startup");
 *   - guard.reload_interval windows always start at a load. */
static void guard_load_rules_now(void)
{
    guard_record_policy_mtimes();
    guard_load_rules();
    atomic_store(&guard_last_reload_check, guard_mono_seconds());
}

/* Compare the mtime of the rules and whitelist files with the ones seen
 * at the last load; re-load on any change. */
static void guard_check_policy_files(void)
{
    struct stat st;
    int need_reload = 0;

    const char *rules_path = GUARD_G(rules_file);
    if (rules_path && *rules_path && stat(rules_path, &st) == 0) {
        if ((long long)st.st_mtime !=
            atomic_load(&guard_last_rules_mtime)) {
            need_reload = 1;
            atomic_store(&guard_last_rules_mtime,
                         (long long)st.st_mtime);
        }
    }

    const char *wl_path = GUARD_G(whitelist_file);
    if (wl_path && *wl_path && stat(wl_path, &st) == 0) {
        if ((long long)st.st_mtime !=
            atomic_load(&guard_last_whitelist_mtime)) {
            need_reload = 1;
            atomic_store(&guard_last_whitelist_mtime,
                         (long long)st.st_mtime);
        }
    }

    if (need_reload) {
        guard_load_rules_now();
    }
}

/* RINIT entry: the mtime check, throttled by guard.reload_interval.  With
 * the interval at 0 (default) this is the historic check on every
 * request — two stat() calls; with N > 0 the check runs at most once per
 * N seconds per worker and every other request skips it entirely. */
static void guard_maybe_reload_rules(void)
{
    zend_long interval = GUARD_G(reload_interval);

    if (interval > 0) {
        /* long long: the exact type of the atomic, so the expected-value
         * pointer is valid on every ABI (zend_long is 32-bit where long
         * is). */
        long long now  = (long long)guard_mono_seconds();
        long long last = atomic_load(&guard_last_reload_check);

        if (now - last < (long long)interval) {
            return;                 /* checked recently: no stat() now */
        }
        if (!atomic_compare_exchange_strong(&guard_last_reload_check,
                                            &last, now)) {
            return;                 /* another thread is checking */
        }
    }
    guard_check_policy_files();
}

ZEND_BEGIN_ARG_INFO_EX(arginfo_guard_reload, 0, 0, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(guard_reload)
{
    ZEND_PARSE_PARAMETERS_NONE();
    if (!GUARD_G(allow_runtime_reload)) {
        php_error_docref(NULL, E_WARNING,
            "guard_reload(): runtime reload is disabled; set "
            "guard.allow_runtime_reload=1 in php.ini or the FPM pool to enable");
        RETURN_FALSE;
    }
    /* Explicit reloads are never delayed by guard.reload_interval. */
    guard_load_rules_now();
    RETURN_TRUE;
}

static const zend_function_entry guard_functions[] = {
    PHP_FE(guard_reload, arginfo_guard_reload)
    PHP_FE_END
};

static PHP_INI_MH(OnUpdateMode)
{
    if (!new_value || ZSTR_LEN(new_value) == 0) {
        return SUCCESS;
    }

    const char *v = ZSTR_VAL(new_value);

    /* Single vocabulary shared with the directory-policy parser (see
     * guard_mode_from_string).  Failure behaviour is unchanged: refuse
     * the update and fail closed to block_all. */
    zend_long new_mode = guard_mode_from_string(v);
    if (new_mode < 0) {
        php_error_docref(NULL, E_WARNING,
            "guard.mode: invalid value '%s'; refusing to disable guard", v);
        GUARD_G(mode) = GUARD_MODE_BLOCK_ALL;
        return FAILURE;
    }

    GUARD_G(mode) = new_mode;
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateLogChannel)
{
    if (!new_value || ZSTR_LEN(new_value) == 0) {
        return SUCCESS;
    }
    const char *v = ZSTR_VAL(new_value);

    if (strcasecmp(v, "file") == 0) {
        GUARD_G(log_channel) = GUARD_LOG_CHANNEL_FILE;
    } else if (strcasecmp(v, "syslog") == 0) {
        GUARD_G(log_channel) = GUARD_LOG_CHANNEL_SYSLOG;
    } else if (strcasecmp(v, "both") == 0) {
        GUARD_G(log_channel) = GUARD_LOG_CHANNEL_BOTH;
    } else {
        php_error_docref(NULL, E_WARNING,
            "guard.log_channel: invalid value '%s'; keeping 'file'", v);
        GUARD_G(log_channel) = GUARD_LOG_CHANNEL_FILE;
        return FAILURE;
    }
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateLogFormat)
{
    if (!new_value || ZSTR_LEN(new_value) == 0) {
        return SUCCESS;
    }
    const char *v = ZSTR_VAL(new_value);

    if (strcasecmp(v, "text") == 0 || strcasecmp(v, "plain") == 0) {
        GUARD_G(log_format) = GUARD_LOG_FORMAT_TEXT;
    } else if (strcasecmp(v, "json") == 0) {
        GUARD_G(log_format) = GUARD_LOG_FORMAT_JSON;
    } else {
        php_error_docref(NULL, E_WARNING,
            "guard.log_format: invalid value '%s'; keeping 'text'", v);
        GUARD_G(log_format) = GUARD_LOG_FORMAT_TEXT;
        return FAILURE;
    }
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateEmptyRulesAction)
{
    if (!new_value || ZSTR_LEN(new_value) == 0) {
        return SUCCESS;
    }
    const char *v = ZSTR_VAL(new_value);
    zend_long val;

    if (strcasecmp(v, "allow") == 0) {
        val = GUARD_EMPTY_RULES_ALLOW;
    } else if (strcasecmp(v, "block") == 0) {
        val = GUARD_EMPTY_RULES_BLOCK;
    } else if (strcasecmp(v, "log") == 0) {
        val = GUARD_EMPTY_RULES_LOG;
    } else {
        php_error_docref(NULL, E_WARNING,
            "guard.empty_rules_action: invalid value '%s'; using 'block'", v);
        GUARD_G(empty_rules_action) = GUARD_EMPTY_RULES_BLOCK;
        return FAILURE;
    }
    GUARD_G(empty_rules_action) = val;
    return SUCCESS;
}

/* guard.reload_interval: non-negative seconds.  A negative or
 * non-numeric value keeps the historic behaviour (check on every
 * request) — the fail-safe side of the trade, since 0 never delays a
 * rules change — and is reported like every other invalid directive. */
static PHP_INI_MH(OnUpdateReloadInterval)
{
    zend_long val;
    double dval;
    zend_uchar type;

    if (!new_value || ZSTR_LEN(new_value) == 0) {
        GUARD_G(reload_interval) = 0;
        return SUCCESS;
    }
    type = is_numeric_string(ZSTR_VAL(new_value), ZSTR_LEN(new_value),
                             &val, &dval, 0);
    if (type != IS_LONG || val < 0) {
        php_error_docref(NULL, E_WARNING,
            "guard.reload_interval: invalid value '%s' (expected whole "
            "seconds >= 0); using 0 (check on every request)",
            ZSTR_VAL(new_value));
        GUARD_G(reload_interval) = 0;
        return FAILURE;
    }
    GUARD_G(reload_interval) = val;
    return SUCCESS;
}

static void guard_check_uncovered_sinks(void)
{
    /* FFI: only dangerous in a web request when ffi.enable=true.
     * "preload" restricts FFI to preloaded files; "0" disables it. */
    if (zend_hash_str_exists(&module_registry, "ffi", sizeof("ffi") - 1)) {
        const char *ffi_enable = zend_ini_string(
            "ffi.enable", sizeof("ffi.enable") - 1, 0);
        if (ffi_enable && strcasecmp(ffi_enable, "true") == 0) {
            php_error_docref(NULL, E_WARNING,
                "guard: FFI is loaded with ffi.enable=true; FFI::cdef() can "
                "bypass php-guard hooks. Set ffi.enable=preload or 0.");
        }
    }

    /* imap_open() is a known RCE vector (CVE-2018-19518): the mailbox
     * string reaches c-client, which may invoke rsh/ssh on it.  It is
     * hooked since the last release, so rules can match the mailbox
     * argument; warn so deployments know the surface exists and should
     * be covered by rules or directory policy. */
    if (zend_hash_str_exists(&module_registry, "imap", sizeof("imap") - 1)) {
        php_error_docref(NULL, E_WARNING,
            "guard: imap extension is loaded; imap_open() is hooked but its "
            "mailbox argument is a known RCE vector (CVE-2018-19518). Ensure "
            "rules cover it.");
    }

    /* mailparse() itself is a parser, but any mail-parsing extension that
     * forks sendmail is part of the same LD_PRELOAD attack surface. Warn
     * so the operator knows it is present. */
    if (zend_hash_str_exists(&module_registry, "mailparse",
                             sizeof("mailparse") - 1)) {
        php_error_docref(NULL, E_WARNING,
            "guard: mailparse extension is loaded; review its use of "
            "mail()/sendmail and the LD_PRELOAD surface.");
    }

    /* mail() and mb_send_mail() are hooked (their 5th parameter is the
     * classic sendmail argument-injection vector and the receiver of the
     * putenv()/LD_PRELOAD chain).  error_log() is NOT hooked: it is too
     * commonly used for ordinary diagnostics to be on the blockable hook
     * list. */

    if (GUARD_G(mode) != GUARD_MODE_BLOCK_PATTERN) {
        return;
    }

    if (GUARD_G(mode) == GUARD_MODE_BLOCK_PATTERN) {
        php_error_docref(NULL, E_NOTICE,
            "guard: block_pattern is a best-effort denylist; "
            "use block_all + whitelist for enforced policy");
    }

    if (GUARD_G(empty_rules_action) != GUARD_EMPTY_RULES_ALLOW) {
        return;
    }

    if (rules_count > 0) {
        return;
    }

    php_error_docref(NULL, E_WARNING,
        "guard: block_pattern mode with empty_rules_action=allow and no "
        "usable rules loaded from '%s'; all hooked calls will be allowed. ",
        GUARD_G(rules_file) ? GUARD_G(rules_file) : "(null)");
}

/* --------------------------------------------------------------------- */
/* Offline rule tester (guard.test_rule="<function> <args>", CLI/phpdbg   */
/* only, runs at request startup before the script).                     */
/*                                                                       */
/* An administrator-side dry run of the policy engine: every loaded      */
/* rule and whitelist entry is evaluated against the sample call (raw    */
/* and shell-normalized) and the report shows which entries fire and     */
/* what each operating mode would do.  It NEVER runs inside a web        */
/* request (see the MINIT guard below) and forces guard.mode=none for    */
/* the remainder of the request so nothing is blocked while testing.     */
/* Canonical invocation:                                                 */
/*   php -d extension=guard.so -d guard.rules_file=rules.conf \          */
/*        -d guard.test_rule='exec rm -rf ${IFS}/tmp' -r '1;'           */
/* --------------------------------------------------------------------- */
static void guard_run_rule_tester(void)
{
    const char *spec = GUARD_G(test_rule) ? GUARD_G(test_rule) : "";
    const char *sp = strpbrk(spec, " \t");
    char func[64];
    size_t flen;
    const char *args = "";
    smart_str norm = {0};
    int have_norm = 0;
    guard_match_ctx ctx;
    int i;

    if (sp) {
        flen = (size_t)(sp - spec);
        args = sp + 1;
        while (*args == ' ' || *args == '\t') {
            args++;
        }
    } else {
        flen = strlen(spec);
    }
    if (flen == 0 || flen >= sizeof(func)) {
        php_printf("guard.test_rule: expected '<function> <args>', e.g. "
                   "-d 'guard.test_rule=exec rm -rf /tmp'\n");
        return;
    }
    memcpy(func, spec, flen);
    func[flen] = '\0';

    /* Optional file context (guard.test_rule_file): what rules with a
     * file= condition are matched against. */
    const char *tfile = GUARD_G(test_rule_file) ? GUARD_G(test_rule_file)
                                                 : "";

    php_printf("=== php-guard %s — offline rule tester ===\n",
               GUARD_VERSION);
    php_printf("rules      : %s\n",
               (GUARD_G(rules_file) && *GUARD_G(rules_file))
                   ? GUARD_G(rules_file) : "(none)");
    php_printf("whitelist  : %s\n",
               (GUARD_G(whitelist_file) && *GUARD_G(whitelist_file))
                   ? GUARD_G(whitelist_file) : "(none)");
    php_printf("function   : %s\n", func);
    php_printf("args       : %s\n", args);
    if (*tfile) {
        php_printf("file       : %s\n", tfile);
    }

    /* The shell-normalized copy the second match pass would use. */
    if (guard_is_shell_func(func)) {
        guard_append_shell_normalized(&norm, args, strlen(args));
        smart_str_0(&norm);
        if (norm.s && ZSTR_LEN(norm.s) > 0) {
            have_norm = 1;
            php_printf("normalized : %s\n", ZSTR_VAL(norm.s));
        }
    }

    guard_ctx_init(&ctx, NULL, *tfile ? tfile : NULL);

    GUARD_LOCK();

    php_printf("loaded     : %d rule(s), %d whitelist entr%s\n",
               rules_count, whitelist_count,
               whitelist_count == 1 ? "y" : "ies");

    php_printf("\nrule matches (raw args):\n");
    for (i = 0; i < rules_count; i++) {
        guard_rule *r = &rules[i];
        if (strcmp(r->function_name, func) != 0 &&
            strcmp(r->function_name, "*") != 0) {
            continue;
        }
        php_printf("  #%-3d %-14s %-40s action=%-5s %s\n",
                   i + 1, r->function_name,
                   r->pattern ? r->pattern : "",
                   r->action_log ? "log" : "block",
                   guard_rule_matches(r, args, &ctx) ? "MATCH" : "-");
    }
    if (rules_count == 0) {
        php_printf("  (no rules loaded)\n");
    }

    if (have_norm) {
        php_printf("rule matches (shell-normalized args):\n");
        for (i = 0; i < rules_count; i++) {
            guard_rule *r = &rules[i];
            if (strcmp(r->function_name, func) != 0 &&
                strcmp(r->function_name, "*") != 0) {
                continue;
            }
            php_printf("  #%-3d %-14s %-40s action=%-5s %s\n",
                       i + 1, r->function_name,
                       r->pattern ? r->pattern : "",
                       r->action_log ? "log" : "block",
                       guard_rule_matches(r, ZSTR_VAL(norm.s), &ctx)
                           ? "MATCH" : "-");
        }
    }

    php_printf("\nwhitelist (raw args):\n");
    for (i = 0; i < whitelist_count; i++) {
        guard_rule *w = &whitelist[i];
        if (strcmp(w->function_name, func) != 0 &&
            strcmp(w->function_name, "*") != 0) {
            continue;
        }
        php_printf("  #%-3d %-14s %-40s %s\n",
                   i + 1, w->function_name,
                   w->pattern ? w->pattern : "",
                   guard_rule_matches(w, args, &ctx) ? "MATCH" : "-");
    }
    if (whitelist_count == 0) {
        php_printf("  (no whitelist loaded)\n");
    }

    /* Verdicts per operating mode (mirrors guard_check_block() plus the
     * shell-normalized second pass of the hook). */
    {
        int wl = guard_whitelist_allows(func, args, &ctx);
        int wl_norm = have_norm
            ? guard_whitelist_allows(func, ZSTR_VAL(norm.s), &ctx) : 0;
        char *rule_raw = NULL;
        char *rule_norm = NULL;
        int blk_raw = 0, blk_norm = 0;

        blk_raw = guard_scan_rules(func, args, &ctx, &rule_raw);
        if (!blk_raw && have_norm) {
            blk_norm = guard_scan_rules(func, ZSTR_VAL(norm.s), &ctx,
                                        &rule_norm);
        }

        php_printf("\nverdicts for this call:\n");
        if (wl || wl_norm) {
            php_printf("  whitelist       : ALLOW — matched whitelist.conf\n");
        } else {
            php_printf("  mode=log        : LOG (recorded, call allowed)\n");
            php_printf("  mode=block_all  : BLOCK\n");
            php_printf("  mode=block_pattern: ");
            if (rules_count == 0) {
                switch (GUARD_G(empty_rules_action)) {
                    case GUARD_EMPTY_RULES_BLOCK:
                        php_printf("BLOCK — (no_rules), empty_rules_action=block\n");
                        break;
                    case GUARD_EMPTY_RULES_LOG:
                        php_printf("LOG — (no_rules), empty_rules_action=log\n");
                        break;
                    default:
                        php_printf("ALLOW — (no_rules), empty_rules_action=allow\n");
                        break;
                }
            } else if (blk_raw) {
                php_printf("BLOCK — rule '%s'\n",
                           (rule_raw && *rule_raw) ? rule_raw : "(block)");
            } else if (blk_norm) {
                php_printf("BLOCK — rule '%s' (shell-normalized args)\n",
                           (rule_norm && *rule_norm) ? rule_norm : "(block)");
            } else {
                php_printf("ALLOW — no rule matched\n");
            }
        }
        if (rule_raw) {
            free(rule_raw);
        }
        if (rule_norm) {
            free(rule_norm);
        }
    }

    GUARD_UNLOCK();

    if (strcmp(func, "include") == 0) {
        php_printf("\nnote: include rules are evaluated by the log-only "
                   "include hook\n      (guard.include_hook=1) and never "
                   "block.\n");
    }

    php_printf("\nnote: guard.test_rule forced guard.mode=none for the "
               "remainder of\n      this request; run it with a no-op "
               "script: -r '1;'\n");

    if (norm.s) {
        zend_string_release(norm.s);
    }
}

PHP_MINIT_FUNCTION(guard)
{
    REGISTER_INI_ENTRIES();

    /* Capture the INI base values of mode/allow_log_file (see the comment
     * on the statics above).  Both are PHP_INI_SYSTEM, so they are final
     * at this point and immutable for the lifetime of the process. */
    guard_base_mode = GUARD_G(mode);
    guard_base_allow_log_file =
        strdup(GUARD_G(allow_log_file) ? GUARD_G(allow_log_file) : "");

    /* Parse the include-filter spec into the process-wide table
     * (PHP_INI_SYSTEM: final here, read-only afterwards). */
    guard_include_filter_parse(GUARD_G(include_filter));

    /* The offline rule tester is CLI/phpdbg-only by design: it prints a
     * report at request startup and disables guard for the request.  A
     * stray php.ini entry on a web SAPI must never do either, so refuse
     * it loudly and ignore it (guard stays fully armed). */
    if (GUARD_G(test_rule) && *GUARD_G(test_rule) && !guard_is_cli_sapi()) {
        php_error_docref(NULL, E_WARNING,
            "guard: guard.test_rule is set but this is not the cli/phpdbg "
            "SAPI; the offline rule tester only runs on the command line "
            "and is ignored here");
    }

    guard_check_uncovered_sinks();
    guard_load_rules_now();
    guard_load_dir_policies(GUARD_G(policy_dir));

    for (int i = 0; i < GUARD_HOOK_COUNT; i++) {
        /* mail() is core and always present.  mb_send_mail() (mbstring)
         * and imap_open() (imap) may not be registered yet when their
         * module is loaded after guard: RINIT retries those slots. */
        guard_hook_function(guard_hook_names[i], guard_hook_fns[i], i);
    }

    orig_compile_string = zend_compile_string;
    zend_compile_string = guard_compile_string;

    orig_compile_file = zend_compile_file;
    zend_compile_file = guard_compile_file;
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(guard)
{
    for (int i = 0; i < GUARD_HOOK_COUNT; i++) {
        zend_function *func = zend_hash_str_find_ptr(
            CG(function_table), guard_hook_names[i],
            strlen(guard_hook_names[i]));
        if (func && func->type == ZEND_INTERNAL_FUNCTION && orig_handlers[i])
            func->internal_function.handler = orig_handlers[i];
    }
    if (orig_compile_string) zend_compile_string = orig_compile_string;
    if (orig_compile_file)   zend_compile_file   = orig_compile_file;
    guard_log_close_caches();
    guard_free_rules();
    guard_free_dir_policies();
    guard_include_filter_free();
    if (guard_base_allow_log_file) {
        free(guard_base_allow_log_file);
        guard_base_allow_log_file = NULL;
    }
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_RINIT_FUNCTION(guard)
{
#if defined(ZTS) && PHP_VERSION_ID < 80000
    ZEND_TSRMLS_CACHE_UPDATE();
#endif

    /* Restore the php.ini base values before the directory policy is
     * applied: guard_apply_dir_policy() writes GUARD_G(mode) and
     * GUARD_G(allow_log_file) directly, and without this restore the
     * most recent matching policy would leak into every later request
     * served by this worker process. */
    GUARD_G(mode)           = guard_base_mode;
    GUARD_G(allow_log_file) = guard_base_allow_log_file;

    guard_apply_dir_policy();

    GUARD_G(log_lines_this_request) = 0;
    GUARD_G(log_limit_reached) = 0;

    /* Reset the per-request header cache for field conditions. */
    GUARD_G(hdr_built) = 0;
    GUARD_G(hdr_blob)  = NULL;
    GUARD_G(hdr_map)   = NULL;

    /* Lazy request_id: NOT generated here.  A request that never triggers
     * a hooked function (the overwhelming majority) must pay nothing —
     * no getrandom() draw, no clock_gettime(), no formatting.  The log
     * writer builds the id on its first use via guard_ensure_request_id().
     * Flush any residue a previous request may have left (only possible
     * when its RSHUTDOWN was skipped), so this request starts clean. */
    guard_flush_log_buffer();

    /* Auto-reload when rules or whitelist file mtime changes — on every
     * request (guard.reload_interval=0, the default) or, with an interval
     * set, at most once per interval: this and the directory-policy
     * lookup above are the only syscalls guard makes in RINIT, so with
     * guard.reload_interval > 0 a request that triggers no hooked
     * function runs an RINIT without any guard syscall at all. */
    guard_maybe_reload_rules();

    /* Offline rule tester (guard.test_rule): runs at CLI/phpdbg request
     * startup — after any mtime-triggered reload so the report reflects
     * the freshest rules — and forces mode=none for the rest of the
     * request.  Never active on web SAPIs (refused at MINIT). */
    if (GUARD_G(test_rule) && *GUARD_G(test_rule) && guard_is_cli_sapi()) {
        guard_run_rule_tester();
        GUARD_G(mode) = GUARD_MODE_NONE;
    }

    /* mb_send_mail() (mbstring) and imap_open() (imap) are registered by
     * their modules, which may be loaded after guard.  Retry any slot
     * that is not hooked yet on every request until the function
     * exists; orig_handlers[slot] doubles as the "already hooked" flag
     * (hooks stay installed for the life of the process). */
    for (int i = 0; i < GUARD_HOOK_COUNT; i++) {
        if (!orig_handlers[i]) {
            GUARD_LOCK();
            if (!orig_handlers[i]) {
                guard_hook_function(guard_hook_names[i], guard_hook_fns[i],
                                    i);
            }
            GUARD_UNLOCK();
        }
    }
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(guard)
{
    /* Write the buffered LOG lines before anything is torn down — this
     * is the normal flush point for guard.log_buffer=1 (opt-in).  BLOCK /
     * ALLOW lines were already written synchronously when they happened,
     * so forensic evidence never depends on this call.  With the default
     * guard.log_buffer=0 the buffer is empty and this is a no-op. */
    guard_flush_log_buffer();

    if (GUARD_G(request_id)) {
        zend_string_release(GUARD_G(request_id));
        GUARD_G(request_id) = NULL;
    }
    if (GUARD_G(hdr_blob)) {
        zend_string_release(GUARD_G(hdr_blob));
        GUARD_G(hdr_blob) = NULL;
    }
    if (GUARD_G(hdr_map)) {
        zend_hash_destroy(GUARD_G(hdr_map));
        FREE_HASHTABLE(GUARD_G(hdr_map));
        GUARD_G(hdr_map) = NULL;
    }
    GUARD_G(hdr_built) = 0;
    return SUCCESS;
}

/* phpinfo() / php -i section: version, active rule engine and the
 * loaded policy sizes — the quick "what am I actually running on"
 * check for operators. */
PHP_MINFO_FUNCTION(guard)
{
    char counts[64];
    int rc = 0, wc = 0;

    GUARD_LOCK();
    rc = rules_count;
    wc = whitelist_count;
    GUARD_UNLOCK();
    snprintf(counts, sizeof(counts), "%d rules, %d whitelist", rc, wc);

    php_info_print_table_start();
    php_info_print_table_header(2, "php-guard support", "enabled");
    php_info_print_table_row(2, "Version", GUARD_VERSION);
#ifdef HAVE_GUARD_PCRE2
    php_info_print_table_row(2, "Rule engine",
                             "PCRE2 (JIT when available)");
#else
    php_info_print_table_row(2, "Rule engine", "POSIX ERE (regcomp/regexec)");
#endif
    php_info_print_table_row(2, "Loaded policy", counts);
    /* Shell-normalization payload decoding: gzip/zlib blobs are inflated
     * when the build found zlib (tests/test_shell_normalize.php reads
     * this row to decide whether the gunzip scenario applies). */
#ifdef HAVE_GUARD_ZLIB
    {
        char zbuf[64];
        snprintf(zbuf, sizeof(zbuf), "zlib %s", zlibVersion());
        php_info_print_table_row(2, "Payload inflate", zbuf);
    }
#else
    php_info_print_table_row(2, "Payload inflate",
                             "unavailable (built without zlib)");
#endif
    php_info_print_table_end();
    DISPLAY_INI_ENTRIES();
}

zend_module_entry guard_module_entry = {
    STANDARD_MODULE_HEADER,
    "guard",
    guard_functions,
    PHP_MINIT(guard),
    PHP_MSHUTDOWN(guard),
    PHP_RINIT(guard),
    PHP_RSHUTDOWN(guard),
    PHP_MINFO(guard),
    GUARD_VERSION,
    PHP_MODULE_GLOBALS(guard),
    PHP_GINIT(guard),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_GUARD
ZEND_GET_MODULE(guard)
#endif