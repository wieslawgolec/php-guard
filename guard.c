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
#define GUARD_HOOK_COUNT         14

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

static void guard_append_shell_normalized(smart_str *out,
                                          const char *s, size_t len)
{
    int sq = 0, dq = 0;
    int ansi = 0;   /* inside $'...' ANSI-C quoting */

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
                    smart_str_appendc(out, (char)strtoul(h, NULL, 16));
                    i += 2;
                } else if (n >= '0' && n <= '7') {
                    unsigned int v = n - '0';
                    int digits = 1;
                    while (digits < 3 && i + 1 < len &&
                           s[i + 1] >= '0' && s[i + 1] <= '7') {
                        v = v * 8 + (unsigned)(s[++i] - '0');
                        digits++;
                    }
                    smart_str_appendc(out, (char)v);
                } else if (n == 'n' || n == 'r' || n == 't') {
                    smart_str_appendc(out, ' ');   /* shell whitespace */
                } else if (n == '\\' || n == '\'' || n == '"') {
                    smart_str_appendc(out, (char)n);
                } else if (n == 'a' || n == 'b' || n == 'e' || n == 'E' ||
                           n == 'f' || n == 'v') {
                    /* control chars: match POSIX [[:cntrl:]] rules */
                    static const unsigned char ctl[] = {
                        ['a'] = 0x07, ['b'] = 0x08, ['e'] = 0x1b,
                        ['E'] = 0x1b, ['f'] = 0x0c, ['v'] = 0x0b
                    };
                    smart_str_appendc(out, (char)ctl[n]);
                } else {
                    /* unknown escape: bash keeps backslash and char */
                    smart_str_appendc(out, '\\');
                    smart_str_appendc(out, (char)n);
                }
                continue;
            }
            if (c == '\n' || c == '\r' || c == '\t') {
                smart_str_appendc(out, ' ');
                continue;
            }
            smart_str_appendc(out, (char)c);
            continue;
        }

        if (c == '\\' && !sq && i + 1 < len) {
            unsigned char n = (unsigned char)s[++i];
            if (n == 'x' && i + 2 < len &&
                isxdigit((unsigned char)s[i + 1]) &&
                isxdigit((unsigned char)s[i + 2])) {
                char h[3] = { s[i + 1], s[i + 2], 0 };
                smart_str_appendc(out, (char)strtoul(h, NULL, 16));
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
                smart_str_appendc(out, (char)v);
                continue;
            }
            smart_str_appendc(out, (char)n);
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
                smart_str_appendc(out, ' ');
                i += 5;
                continue;
            }
            if (i + 4 <= len && memcmp(s + i, "$IFS", 4) == 0) {
                char next = (i + 4 < len) ? s[i + 4] : 0;
                if (!isalnum((unsigned char)next) && next != '_') {
                    smart_str_appendc(out, ' ');
                    i += 3;
                    continue;
                }
            }
        }

        if (!sq && (c == '\n' || c == '\r' || c == '\t')) {
            smart_str_appendc(out, ' ');
            continue;
        }

        smart_str_appendc(out, (char)c);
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
 * MSHUTDOWN restores). */
static const char *const guard_hook_names[GUARD_HOOK_COUNT] = {
    "exec","system","shell_exec","passthru","proc_open",
    "popen","pcntl_exec","putenv","dl","assert","mail","mb_send_mail",
    "error_log","imap_open"
};
static zif_handler guard_hook_fns[GUARD_HOOK_COUNT] = {
    hook_exec, hook_system, hook_shell_exec, hook_passthru, hook_proc_open,
    hook_popen, hook_pcntl_exec, hook_putenv, hook_dl, hook_assert,
    hook_mail, hook_mb_send_mail, hook_error_log, hook_imap_open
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
    guard_load_rules();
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

PHP_MINIT_FUNCTION(guard)
{
    REGISTER_INI_ENTRIES();

    /* Capture the INI base values of mode/allow_log_file (see the comment
     * on the statics above).  Both are PHP_INI_SYSTEM, so they are final
     * at this point and immutable for the lifetime of the process. */
    guard_base_mode = GUARD_G(mode);
    guard_base_allow_log_file =
        strdup(GUARD_G(allow_log_file) ? GUARD_G(allow_log_file) : "");

    guard_check_uncovered_sinks();
    guard_load_rules();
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

    guard_generate_request_id();

    /* Auto-reload when rules or whitelist file mtime changes */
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
        guard_load_rules();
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

zend_module_entry guard_module_entry = {
    STANDARD_MODULE_HEADER,
    "guard",
    guard_functions,
    PHP_MINIT(guard),
    PHP_MSHUTDOWN(guard),
    PHP_RINIT(guard),
    PHP_RSHUTDOWN(guard),
    NULL,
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