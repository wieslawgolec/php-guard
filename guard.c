#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "zend_compile.h"
#include "zend_extensions.h"
#include "zend_builtin_functions.h"
#include "zend_smart_str.h"
#include "zend_ini_scanner.h"
#include "SAPI.h"
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <time.h>
#include <regex.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <stdatomic.h>
#include <pwd.h>
#include <grp.h>
#include <ctype.h>
#include <fnmatch.h>
#include <sys/random.h>
#include <syslog.h>
#if defined(__linux__)
#include <sys/syscall.h>      /* SYS_getrandom (kernel >= 3.17) */
#endif

#define GUARD_VERSION "0.0.4-alpha"

#define GUARD_MODE_NONE          0   /* extension effectively disabled */
#define GUARD_MODE_DISABLED      GUARD_MODE_NONE
#define GUARD_MODE_LOG           1
#define GUARD_MODE_BLOCK_ALL     2
#define GUARD_MODE_BLOCK_PATTERN 3
#define GUARD_MODE_INHERIT      (-1) /* policy does not override */

#define GUARD_EMPTY_RULES_ALLOW 0
#define GUARD_EMPTY_RULES_BLOCK 1
#define GUARD_EMPTY_RULES_LOG   2

#define GUARD_LOG_CHANNEL_FILE   0   /* guard.log_file only (default)   */
#define GUARD_LOG_CHANNEL_SYSLOG 1   /* syslog BLOCK events only        */
#define GUARD_LOG_CHANNEL_BOTH    2   /* file + syslog BLOCK events      */

/* Stringify PHP_MAJOR_VERSION / PHP_MINOR_VERSION into "8.1" form */
#define GUARD_STR_HELPER(x) #x
#define GUARD_STR(x)        GUARD_STR_HELPER(x)
#define GUARD_PHP_MM        GUARD_STR(PHP_MAJOR_VERSION) "." GUARD_STR(PHP_MINOR_VERSION)

#define GUARD_DEFAULT_RULES_FILE "/etc/php-guard/" GUARD_PHP_MM "/rules.conf"
#define GUARD_DEFAULT_EXCEPTION_FILE "/etc/php-guard/" GUARD_PHP_MM "/whitelist.conf"
#define GUARD_DEFAULT_POLICY_DIR "/etc/php-guard/" GUARD_PHP_MM "/policy.d"
#define GUARD_DEFAULT_LOG_FILE   "/var/log/php" GUARD_PHP_MM "-guard.log"

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifdef ZTS
# if PHP_VERSION_ID < 80000
ZEND_TSRMLS_CACHE_DEFINE()
# endif
#endif

/* Mutex for protecting shared rule data in ZTS builds */
#ifdef ZTS
static pthread_mutex_t guard_mutex = PTHREAD_MUTEX_INITIALIZER;
#define GUARD_LOCK()   pthread_mutex_lock(&guard_mutex)
#define GUARD_UNLOCK() pthread_mutex_unlock(&guard_mutex)
#else
#define GUARD_LOCK()
#define GUARD_UNLOCK()
#endif

/* Always-available mutex for serializing log writes within a process (safe on all PHP 7.0–8.7 builds) */
static pthread_mutex_t guard_log_mutex = PTHREAD_MUTEX_INITIALIZER;
#define GUARD_LOG_LOCK()   pthread_mutex_lock(&guard_log_mutex)
#define GUARD_LOG_UNLOCK() pthread_mutex_unlock(&guard_log_mutex)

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

#if PHP_VERSION_ID < 80100
static void guard_append_double(
    smart_str *str,
    double num,
    int precision,
    int zero_fraction
)
{
    char buf[128];

    (void) zero_fraction;

    /* Negative precision means "use default".  17 digits gives a
     * round-trip-safe representation for logging purposes. */
    if (precision < 0) {
        precision = 17;
    }

    snprintf(buf, sizeof(buf), "%.*g", precision, num);
    smart_str_appendl(str, buf, strlen(buf));
}
#else
#define guard_append_double(str, num, precision, zero_fraction) \
    smart_str_append_double((str), (num), (precision), (zero_fraction))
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

/* Extra matchable fields for guard_list rules / whitelist entries.
 *
 * Rule grammar (both rules.conf and the whitelist file):
 *
 *     <function> <args_pattern> [field=pattern ...]
 *
 * The first two tokens keep their historic meaning (function name and
 * POSIX ERE against the stringified arguments).  Every further token is
 * an optional key=value condition; all conditions are ANDed.  Supported
 * fields map onto the fields already present in the log format:
 *
 *     header=<glob>            whole serialized HTTP header blob
 *     header.<Name>=<glob>     one specific header (name case-insensitive)
 *     user_agent=<glob>        raw User-Agent
 *     file=<glob>              file the call was made from (nearest user frame)
 *     backtrace_file=<glob>    file from the nearest backtrace frame
 *
 * A value of exactly "*" is a no-op ("match anything / ignore this
 * condition").  Inside a value "*" is a glob wildcard via fnmatch()
 * WITHOUT FNM_PATHNAME, so it also matches '/' in paths.  Header names
 * are normalised to lowercase at parse time (RFC 9110 case-insensitivity)
 * and looked up in a lowercase-keyed map built once per request.
 */
typedef enum {
    GUARD_FIELD_HEADER_ANY,      /* header=...          -> whole blob     */
    GUARD_FIELD_HEADER_NAMED,    /* header.<Name>=...                     */
    GUARD_FIELD_USER_AGENT,      /* user_agent=...                        */
    GUARD_FIELD_FILE,            /* file=...                              */
    GUARD_FIELD_BT_FILE          /* backtrace_file=...                    */
} guard_field_kind;

typedef struct {
    guard_field_kind kind;
    char *header_name_lc;   /* lowercase, only for GUARD_FIELD_HEADER_NAMED */
    char *pattern;          /* fnmatch() glob pattern */
    int    match_all;       /* pattern was exactly "*" -> no-op */
} guard_condition;

typedef struct {
    char *function_name;
    char *pattern;
    regex_t regex;
    int    regex_ok;
    int    is_wildcard;
    int    action_log;      /* matched rule records its rule text in the
                             * log but does NOT block; a matching blocking
                             * rule still wins regardless of order
                             * (fail-safe).  Set by "action=log". */
    guard_condition *conditions;
    int    condition_count;
    int    condition_cap;
} guard_rule;

static guard_rule *rules       = NULL;
static int            rules_count = 0;
static int            rules_cap   = 0;

static guard_rule *whitelist       = NULL;
static int            whitelist_count = 0;
static int            whitelist_cap   = 0;

/* Set when any loaded rule's function name is exactly "include" (used by
 * the log-only include/require visibility hook; recomputed on every rule
 * load).  When no include rules exist the hook only logs paths that hit
 * a built-in suspicious-path indicator; when include rules exist they are
 * evaluated in full. */
static int guard_include_rules_present = 0;

static atomic_int guard_need_headers = 0;
static atomic_int guard_need_bt_file = 0;

#define GUARD_MAX_RULE_TOKENS 32

typedef struct {
    int *indices;
    int  count;
    int  cap;
} rule_indices;

static HashTable by_func_hash;
static zend_bool by_func_hash_valid = 0;

typedef struct {
    char *path;              /* canonical absolute prefix, no trailing slash */
    size_t path_len;
    zend_long mode;
    char *allow_log_file;    /* NULL means inherit; "" means explicitly unset */
    char *source;            /* file basename, for diagnostics */
} guard_dir_policy;

static guard_dir_policy *guard_dir_policies = NULL;
static int                guard_dir_policy_count = 0;

#define GUARD_HASH_THRESHOLD 200

ZEND_BEGIN_MODULE_GLOBALS(guard)
    char        *log_file;
    char        *allow_log_file;
    char        *rules_file;
    char        *policy_dir;
    char        *whitelist_file;
    char        *policy_owner;
    char        *policy_group;
    zend_long    mode;
    zend_bool    backtrace;
    zend_bool    backtrace_log;
    zend_long    empty_rules_action;
    zend_bool    allow_runtime_reload;
    zend_long    max_log_lines_per_request;
    zend_long    max_log_size;
    zend_long    max_arg_length;
    zend_bool    include_hook;    /* log-only visibility for include/require */
    zend_bool    error_log_hook; /* log-only visibility for error_log()     */
    zend_bool    log_request_vars; /* GET/POST/COOKIE on BLOCK lines        */
    zend_long    log_channel;      /* file / syslog / both                  */
    zend_long    log_lines_this_request;
    zend_bool    log_limit_reached;
    zend_string *request_id;

    /* Per-request HTTP header cache for field conditions (built lazily
     * on the first header/user_agent condition evaluation, freed in
     * RSHUTDOWN).  hdr_blob is the serialized "Name: value\n" blob used
     * by bare header=... conditions; hdr_map maps lowercase header names
     * to their values for header.<Name>=... lookups. */
    zend_bool    hdr_built;
    zend_string *hdr_blob;
    HashTable   *hdr_map;
ZEND_END_MODULE_GLOBALS(guard)

ZEND_DECLARE_MODULE_GLOBALS(guard)
#define GUARD_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(guard, v)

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
     * Secret-looking keys are redacted to "***"; the whole field is
     * bounded by guard.max_arg_length.  BLOCK lines only: the cost is
     * paid exactly when the forensic content matters. */
    STD_PHP_INI_ENTRY("guard.log_request_vars", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      log_request_vars, zend_guard_globals, guard_globals)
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

    if (guard_random_bytes(rnd, sizeof(rnd)) == 0) {
        static const char h[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(rnd); i++) {
            hex[i * 2]     = h[rnd[i] >> 4];
            hex[i * 2 + 1] = h[rnd[i] & 0x0f];
        }
        hex[16] = '\0';
    } else {
        snprintf(hex, sizeof(hex), "%08x%08x",
                 (unsigned)time(NULL),
                 (unsigned)rand());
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

static zend_string *get_server_var(const char *key)
{
    zval *val = NULL;
    zval *server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) == IS_ARRAY) {
        val = zend_hash_str_find(Z_ARRVAL_P(server), key, strlen(key));
        if (val && Z_TYPE_P(val) == IS_STRING) {
            return Z_STR_P(val);
        }
    }
    /* CLI (and any script that rebuilt $_SERVER): the populated copy
     * lives in the global symbol table, while http_globals can hold a
     * separate empty array.  On web SAPIs both point at the same array,
     * so the fallback is a no-op there. */
    zval *sym = zend_hash_str_find(&EG(symbol_table), "_SERVER",
                                   sizeof("_SERVER") - 1);
    if (sym && Z_TYPE_P(sym) == IS_ARRAY &&
        (Z_TYPE_P(server) != IS_ARRAY ||
         Z_ARRVAL_P(sym) != Z_ARRVAL_P(server))) {
        val = zend_hash_str_find(Z_ARRVAL_P(sym), key, strlen(key));
        if (val && Z_TYPE_P(val) == IS_STRING) {
            return Z_STR_P(val);
        }
    }
    return NULL;
}

static zend_string *guard_escape(const char *s, size_t len)
{
    smart_str out = {0};
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        switch (c) {
            case '\n': smart_str_appendl(&out, "\\n", 2); break;
            case '\r': smart_str_appendl(&out, "\\r", 2); break;
            case '\t': smart_str_appendl(&out, "\\t", 2); break;
            case '\\': smart_str_appendl(&out, "\\\\", 2); break;
            case '|':  smart_str_appendl(&out, "\\|", 2); break;
            case '\0': smart_str_appendl(&out, "\\0", 2); break;
            case '<': smart_str_appendl(&out, "\\x3c", 4); break;
            case '>': smart_str_appendl(&out, "\\x3e", 4); break;
            case '?': smart_str_appendl(&out, "\\x3f", 4); break;
            default: smart_str_appendc(&out, c); break;
        }
    }
    smart_str_0(&out);
    return out.s ? out.s : ZSTR_EMPTY_ALLOC();
}

static zend_string *guard_escape_server_var(const char *key)
{
    zend_string *v = get_server_var(key);
    if (!v) {
        return NULL;
    }
    return guard_escape(ZSTR_VAL(v), ZSTR_LEN(v));
}

/* returns non-zero when a captured argument string exceeds
 * guard.max_arg_length. */
static zend_bool guard_args_oversize(size_t len)
{
    zend_long cap = GUARD_G(max_arg_length);
    return cap > 0 && len > (size_t)cap;
}

/* bounded copy for argument strings that exceed
 * guard.max_arg_length.  The copy is capped and ends with an explicit
 * marker so operators can tell a truncated capture from a complete one.
 * Returns a malloc'd NUL-terminated string, or NULL when the input is
 * within the cap or on allocation failure (callers then keep the
 * original string but still treat the call as oversize — fail closed). */
static char *guard_cap_args(const char *s, size_t len)
{
    zend_long cap = GUARD_G(max_arg_length);
    static const char marker[] = " ...[guard:TRUNCATED]";
    size_t keep;
    char *out;

    if (cap <= 0 || len <= (size_t)cap) {
        return NULL;
    }

    keep = (size_t)cap;
    if (keep > sizeof(marker) - 1) {
        keep -= sizeof(marker) - 1;
    } else {
        keep = 0;
    }

    out = malloc(keep + sizeof(marker));
    if (!out) {
        return NULL;
    }
    if (keep) {
        memcpy(out, s, keep);
    }
    memcpy(out + keep, marker, sizeof(marker));   /* includes the NUL */
    return out;
}

static zend_long guard_mode_from_string(const char *v)
{
    if (!v) {
        return -1;
    }
    if (strcasecmp(v, "block_all") == 0)     return GUARD_MODE_BLOCK_ALL;
    if (strcasecmp(v, "block_pattern") == 0) return GUARD_MODE_BLOCK_PATTERN;
    if (strcasecmp(v, "log") == 0)           return GUARD_MODE_LOG;
    return -1;
}

/* Defined below with the field-condition machinery. */
static void guard_rule_clear(guard_rule *r);

static void guard_free_rules(void)
{
    for (int i = 0; i < rules_count; i++) {
        guard_rule_clear(&rules[i]);
    }
    free(rules);
    rules = NULL; rules_count = 0; rules_cap = 0;

    for (int i = 0; i < whitelist_count; i++) {
        guard_rule_clear(&whitelist[i]);
    }
    free(whitelist);
    whitelist = NULL; whitelist_count = 0; whitelist_cap = 0;

    if (by_func_hash_valid) {
        zend_hash_destroy(&by_func_hash);
        by_func_hash_valid = 0;
    }
}

/* Context object handed to the INI callback for one file. */
typedef struct {
    char *path;
    zend_long mode;
    char *allow_log_file;
    int seen_path;
    int seen_mode;
    int seen_allow_log;
} guard_ini_ctx;

/* RAW scanner keeps surrounding double quotes; strip exactly one layer. */
static char *guard_dup_unquoted(const char *val)
{
    size_t len = strlen(val);
    if (len >= 2 && val[0] == '"' && val[len - 1] == '"') {
        char *r = malloc(len - 1);
        if (!r) {
            return NULL;
        }
        memcpy(r, val + 1, len - 2);
        r[len - 2] = '\0';
        return r;
    }
    return strdup(val);
}

static void guard_ini_cb(zval *arg1, zval *arg2, zval *arg3,
                         int type, void *arg)
{
    guard_ini_ctx *ctx = (guard_ini_ctx *)arg;

    (void)arg3;

    if (type != ZEND_INI_PARSER_ENTRY || !arg1) {
        return;
    }
    if (arg2 == NULL) {          /* key without value: treat as empty */
        ZVAL_EMPTY_STRING(arg2);
    }
    if (Z_TYPE_P(arg2) != IS_STRING) {
        return;
    }

    const char *key = Z_STRVAL_P(arg1);
    const char *val = Z_STRVAL_P(arg2);

    if (strcmp(key, "path") == 0) {
        free(ctx->path);
        ctx->path = guard_dup_unquoted(val);
        ctx->seen_path = 1;
    } else if (strcmp(key, "guard.mode") == 0) {
        zend_long m = guard_mode_from_string(val);
        if (m < 0) {
            php_error_docref(NULL, E_WARNING,
                "guard: invalid guard.mode '%s' in dir policy, ignoring file",
                val);
            ctx->seen_mode = -1;
            return;
        }
        ctx->mode = m;
        ctx->seen_mode = 1;
    } else if (strcmp(key, "guard.allow_log_file") == 0) {
        free(ctx->allow_log_file);
        ctx->allow_log_file = guard_dup_unquoted(val);
        ctx->seen_allow_log = 1;
    } else {
        php_error_docref(NULL, E_WARNING,
            "guard: unknown key '%s' in dir policy file", key);
    }
}

/* PHP 8.6 converted PG(doc_root) from char* to zend_string*.
 * Older versions still expose the raw char*. */
static const char *guard_get_doc_root(void)
{
#if PHP_VERSION_ID >= 80600
    zend_string *dr = PG(doc_root);
    return (dr && ZSTR_LEN(dr) > 0) ? ZSTR_VAL(dr) : NULL;
#else
    return PG(doc_root);
#endif
}

/* Canonicalise a directory path. Returns malloc'd string or NULL. */
static char *guard_realpath_dir(const char *in)
{
    if (!in || in[0] != '/') {
        return NULL;
    }
    char *rp = realpath(in, NULL);
    if (!rp) {
        return NULL;
    }
    size_t n = strlen(rp);
    /* strip trailing slash unless root */
    while (n > 1 && rp[n - 1] == '/') {
        rp[--n] = '\0';
    }
    return rp;
}

static int guard_cmp_policy(const void *a, const void *b)
{
    const guard_dir_policy *pa = a;
    const guard_dir_policy *pb = b;
    /* longest prefix first, then lexically-later file first */
    if (pa->path_len != pb->path_len) {
        return pa->path_len < pb->path_len ? 1 : -1;
    }
    return strcmp(pb->source ? pb->source : "",
                  pa->source ? pa->source : "");
}

/* Resolve an owner/group spec string to a numeric UID/GID.
 *   "" or "*"  -> -1  (skip the check)
 *   all digits -> numeric value
 *   other      -> getpwnam() / getgrnam()
 *   failure    -> -2  (fail closed: do not load any policy files) */
static zend_long guard_resolve_owner(const char *spec)
{
    if (!spec || !*spec || strcmp(spec, "*") == 0) {
        return -1;
    }
    zend_bool digits = 1;
    for (const char *p = spec; *p; p++) {
        if (*p < '0' || *p > '9') {
            digits = 0;
            break;
        }
    }
    if (digits) {
        return atoll(spec);
    }
    struct passwd *pw = getpwnam(spec);
    if (!pw) {
        return -2;
    }
    return (zend_long)pw->pw_uid;
}

static int guard_validate_policy_fd(int fd, const char *label,
                                    zend_long want_uid,
                                    zend_long want_gid,
                                    struct stat *st_out)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing non-regular file '%s'", label);
        return -1;
    }
    if (want_uid >= 0 && (zend_long)st.st_uid != want_uid) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing '%s': owner uid=%u, expected %ld",
            label, (unsigned)st.st_uid, (long)want_uid);
        return -1;
    }
    if (want_gid >= 0 && (zend_long)st.st_gid != want_gid) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing '%s': group gid=%u, expected %ld",
            label, (unsigned)st.st_gid, (long)want_gid);
        return -1;
    }
    if (st.st_mode & S_IWOTH) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing '%s': world-writable", label);
        return -1;
    }
    if (st_out) {
        *st_out = st;
    }
    return 0;
}

static int guard_open_secure_file(const char *path,
                                  zend_long want_uid,
                                  zend_long want_gid,
                                  int *fd_out,
                                  struct stat *st_out)
{
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#else
    php_error_docref(NULL, E_WARNING,
        "guard: O_NOFOLLOW unavailable; refusing to load '%s'", path);
    return -1;
#endif

    int fd = open(path, flags);
    if (fd < 0) {
        if (errno != ENOENT) {
            php_error_docref(NULL, E_WARNING,
                "guard: cannot open '%s': %s", path, strerror(errno));
        }
        return -1;
    }

    if (guard_validate_policy_fd(fd, path, want_uid, want_gid, st_out) != 0) {
        close(fd);
        return -1;
    }

    *fd_out = fd;
    return 0;
}

static zend_long guard_resolve_group(const char *spec)
{
    if (!spec || !*spec || strcmp(spec, "*") == 0) {
        return -1;
    }
    zend_bool digits = 1;
    for (const char *p = spec; *p; p++) {
        if (*p < '0' || *p > '9') {
            digits = 0;
            break;
        }
    }
    if (digits) {
        return atoll(spec);
    }
    struct group *gr = getgrnam(spec);
    if (!gr) {
        return -2;
    }
    return (zend_long)gr->gr_gid;
}

static int guard_parse_ini_fd(int fd, zend_ini_parser_cb_t cb, void *arg)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || st.st_size > 1024 * 1024) {
        return FAILURE;
    }

    size_t size = (size_t)st.st_size;
    char *buf = malloc(size + 1);
    if (!buf) {
        return FAILURE;
    }

    size_t off = 0;
    while (off < size) {
        ssize_t n = read(fd, buf + off, size - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            free(buf);
            return FAILURE;
        }
        off += (size_t)n;
    }

    buf[off] = '\0';
    int ret = zend_parse_ini_string(buf, 0, ZEND_INI_SCANNER_RAW, cb, arg);
    free(buf);
    return ret;
}

static int guard_open_secure_at(int dirfd, const char *name,
                                zend_long want_uid,
                                zend_long want_gid,
                                int *fd_out,
                                struct stat *st_out)
{
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#else
    php_error_docref(NULL, E_WARNING,
        "guard: O_NOFOLLOW unavailable; refusing '%s'", name);
    return -1;
#endif

    int fd = openat(dirfd, name, flags);
    if (fd < 0) {
        if (errno != ENOENT) {
            php_error_docref(NULL, E_WARNING,
                "guard: cannot open '%s': %s", name, strerror(errno));
        }
        return -1;
    }

    if (guard_validate_policy_fd(fd, name, want_uid, want_gid, st_out) != 0) {
        close(fd);
        return -1;
    }

    *fd_out = fd;
    return 0;
}

static int guard_open_policy_dir(const char *dir)
{
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#else
    php_error_docref(NULL, E_WARNING,
        "guard: O_NOFOLLOW unavailable; refusing policy directory '%s'", dir);
    return -1;
#endif

    int fd = open(dir, flags);
    if (fd < 0) {
        if (errno != ENOENT) {
            php_error_docref(NULL, E_WARNING,
                "guard: cannot open policy directory '%s': %s",
                dir, strerror(errno));
        }
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        php_error_docref(NULL, E_WARNING,
            "guard: policy path '%s' is not a directory", dir);
        close(fd);
        return -1;
    }

    return fd;
}

static void guard_load_dir_policies(const char *dir)
{
    if (!dir || !*dir) {
        return;
    }

   zend_long want_uid = guard_resolve_owner(GUARD_G(policy_owner));
   zend_long want_gid = guard_resolve_group(GUARD_G(policy_group));

   if (want_uid == -2) {
       php_error_docref(NULL, E_WARNING,
           "guard: policy_owner '%s' cannot be resolved; aborting policy load",
           GUARD_G(policy_owner) ? GUARD_G(policy_owner) : "(null)");
       return;
   }
   if (want_gid == -2) {
       php_error_docref(NULL, E_WARNING,
           "guard: policy_group '%s' cannot be resolved; aborting policy load",
           GUARD_G(policy_group) ? GUARD_G(policy_group) : "(null)");
       return;
   }

    /* Reject policy_dir if it is inside DOCUMENT_ROOT. Use PG(doc_root)
     * rather than SG(request_info).document_root: this function runs at
     * MINIT, when SAPI request globals are not initialised. */
    const char *docroot_ini = guard_get_doc_root();
    if (docroot_ini && *docroot_ini) {
        char *dr = guard_realpath_dir(docroot_ini);
        char *pd = guard_realpath_dir(dir);
        if (dr && pd) {
            size_t dl = strlen(dr);
            if (strncmp(pd, dr, dl) == 0 &&
                (pd[dl] == '/' || pd[dl] == '\0')) {
                php_error_docref(NULL, E_WARNING,
                    "guard: policy_dir '%s' is inside DOCUMENT_ROOT; refusing",
                    dir);
                free(pd);
                free(dr);
                return;
            }
        }
        free(dr);
        free(pd);
    }

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) {
        if (errno != ENOENT) {
            php_error_docref(NULL, E_WARNING,
                "guard: cannot open policy directory '%s': %s",
                dir, strerror(errno));
        }
        return;
    }

    DIR *dp = fdopendir(dirfd);
    if (!dp) {
        close(dirfd);
        return;
    }

    zend_string **files = NULL;
    size_t file_cnt = 0;

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *n = de->d_name;
        if (n[0] == '.') {
            continue;
        }
        size_t len = strlen(n);
        if (len < 5 || strcmp(n + len - 5, ".conf") != 0) {
            continue;
        }
        files = realloc(files, sizeof(*files) * (file_cnt + 1));
        files[file_cnt++] = zend_string_init(n, len, 0);
    }
    closedir(dp);

    for (size_t i = 1; i < file_cnt; i++) {
        zend_string *cur = files[i];
        size_t j = i;
        while (j > 0 && strcmp(ZSTR_VAL(files[j - 1]), ZSTR_VAL(cur)) > 0) {
            files[j] = files[j - 1];
            j--;
        }
        files[j] = cur;
    }

    /* Re-open the directory for openat().  If this fails we still free
     * the name list and return. */
    int dirfd2 = guard_open_policy_dir(dir);
    if (dirfd2 < 0) {
        for (size_t i = 0; i < file_cnt; i++) {
            zend_string_release(files[i]);
        }
        free(files);
        return;
    }    

    for (size_t i = 0; i < file_cnt; i++) {
        const char *name = ZSTR_VAL(files[i]);

         int fd;
         struct stat st;
        if (guard_open_secure_at(dirfd2, name, want_uid, want_gid, &fd, &st) != 0) {
            continue;
        }

         guard_ini_ctx ctx = {0};
         int parse_ret = guard_parse_ini_fd(fd, guard_ini_cb, &ctx);
         close(fd);
         if (parse_ret != SUCCESS) {
            php_error_docref(NULL, E_WARNING,
                "guard: failed to parse policy file '%s'", name);
            free(ctx.path);
            free(ctx.allow_log_file);
            continue;
         }

        if (!ctx.seen_path || !ctx.path || ctx.path[0] != '/') {
            php_error_docref(NULL, E_WARNING,
                "guard: policy file '%s' missing absolute 'path' key", name);
            free(ctx.path);
            free(ctx.allow_log_file);
            continue;
        }
        if (ctx.seen_mode == -1) {
            free(ctx.path);
            free(ctx.allow_log_file);
            continue;
        }

        char *canon = guard_realpath_dir(ctx.path);
        free(ctx.path);
        if (!canon) {
            php_error_docref(NULL, E_WARNING,
                "guard: policy file '%s' path cannot be resolved", name);
            free(ctx.allow_log_file);
            continue;
        }

        if (docroot_ini && *docroot_ini) {
            char *dr = guard_realpath_dir(docroot_ini);
            if (dr) {
                size_t dl = strlen(dr);
                if (strncmp(canon, dr, dl) == 0 &&
                    (canon[dl] == '/' || canon[dl] == '\0')) {
                    php_error_docref(NULL, E_WARNING,
                        "guard: policy path '%s' is inside DOCUMENT_ROOT",
                        canon);
                    free(canon);
                    free(dr);
                    free(ctx.allow_log_file);
                    continue;
                }
                free(dr);
            }
        }

        /* Grow the policy array.  Avoid the intermediate calloc that
         * the previous version leaked.  Keep the old pointer on failure. */
        guard_dir_policy *new_arr = realloc(guard_dir_policies,
            sizeof(*guard_dir_policies) * (guard_dir_policy_count + 1));
        if (!new_arr) {
            free(canon);
            free(ctx.allow_log_file);
            php_error_docref(NULL, E_WARNING,
                "guard: out of memory loading policies");
            break;
        }
        guard_dir_policies = new_arr;

        guard_dir_policy *pol = &guard_dir_policies[guard_dir_policy_count++];
        memset(pol, 0, sizeof(*pol));
        pol->path = canon;
        pol->path_len = strlen(canon);
        pol->mode = ctx.seen_mode ? ctx.mode : (zend_long)GUARD_MODE_INHERIT;
        pol->allow_log_file = ctx.allow_log_file;
        pol->source = strdup(name);
    }

    close(dirfd2);

    for (size_t i = 0; i < file_cnt; i++) {
        zend_string_release(files[i]);
    }
    free(files);

    qsort(guard_dir_policies, guard_dir_policy_count,
          sizeof(*guard_dir_policies), guard_cmp_policy);
}

/* --------------------------------------------------------------------- */
/* Field conditions: tokenizer, parsing, per-request context and matching */
/* --------------------------------------------------------------------- */

static void ensure_server_loaded(void);   /* defined below, near the logger */

static void guard_free_tokens(char **tokens, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        free(tokens[i]);
    }
}

/* Release every heap pointer owned by a rule (used both when a rule line
 * is rejected at load time and by guard_free_rules()). */
static void guard_rule_clear(guard_rule *r)
{
    int i;
    if (r->regex_ok && !r->is_wildcard) {
        regfree(&r->regex);
    }
    free(r->function_name);
    free(r->pattern);
    for (i = 0; i < r->condition_count; i++) {
        free(r->conditions[i].header_name_lc);
        free(r->conditions[i].pattern);
    }
    free(r->conditions);
    memset(r, 0, sizeof(*r));
}

typedef enum {
    GUARD_TOK_NORMAL,
    GUARD_TOK_DQUOTE,
    GUARD_TOK_SQUOTE,
    GUARD_TOK_ESCAPE
} guard_tok_state;

/* Whitespace-separated tokens for rule lines.
 *
 *  - "..." and '...' keep spaces literal; a quote may start mid-token so
 *    file="/var/www/my dir/*" works.
 *  - Inside double quotes: \" -> ", \\ -> \, \n -> newline, \t -> tab;
 *    any other escape keeps the backslash literally (regexes rely on
 *    \d, \(, ...).
 *  - Inside single quotes there are no escapes; only ' ends the token.
 *  - Outside quotes a backslash escapes whitespace (\<space> becomes a
 *    literal space); any other backslash sequence is kept verbatim so
 *    legacy unquoted regex patterns survive unchanged.
 *  - A '#' that starts a token (start of line or after whitespace,
 *    outside quotes) begins a comment running to end of line; '#' inside
 *    a token or inside quotes is preserved.
 *
 * Returns the number of tokens (up to max_tokens), -1 on out-of-memory
 * or a too-long token, -2 on an unterminated quote.  Tokens are malloc'd
 * copies; the caller frees them with guard_free_tokens(). */
static int guard_tokenize_rule(const char *line, char **tokens, int max_tokens)
{
    guard_tok_state st = GUARD_TOK_NORMAL;
    char   *buf;
    size_t  blen = 0, bcap = 256;
    int     tcount = 0;
    int     rc = -1;
    const char *p = line;

    buf = malloc(bcap);
    if (!buf) {
        return -1;
    }

#define GUARD_TOK_APPEND(ch)                                            \
    do {                                                                \
        if (blen + 1 >= bcap) {                                         \
            size_t ncap = bcap * 2;                                     \
            char *nb = realloc(buf, ncap);                              \
            if (!nb) { goto out; }                                      \
            buf = nb;                                                   \
            bcap = ncap;                                                \
        }                                                               \
        buf[blen++] = (char)(ch);                                       \
    } while (0)

    while (*p) {
        char c = *p++;

        if (st == GUARD_TOK_ESCAPE) {
            /* Outside quotes a backslash escapes whitespace only; any
             * other sequence keeps the backslash verbatim so legacy
             * unquoted regex patterns (\|, \$, \(, \d ...) survive. */
            if (c == ' ' || c == '\t') {
                GUARD_TOK_APPEND(' ');
            } else {
                GUARD_TOK_APPEND('\\');
                GUARD_TOK_APPEND(c);
            }
            st = GUARD_TOK_NORMAL;
            continue;
        }
        if (st == GUARD_TOK_DQUOTE) {
            if (c == '\\' && *p) {
                if (*p == '"' || *p == '\\') { GUARD_TOK_APPEND(*p); p++; }
                else if (*p == 'n')          { GUARD_TOK_APPEND('\n'); p++; }
                else if (*p == 't')          { GUARD_TOK_APPEND('\t'); p++; }
                else GUARD_TOK_APPEND('\\');   /* keep backslash literally */
                continue;
            }
            if (c == '"') { st = GUARD_TOK_NORMAL; continue; }
            GUARD_TOK_APPEND(c);
            continue;
        }
        if (st == GUARD_TOK_SQUOTE) {
            if (c == '\'') { st = GUARD_TOK_NORMAL; continue; }
            GUARD_TOK_APPEND(c);
            continue;
        }

        /* GUARD_TOK_NORMAL */
        if (c == '"')  { st = GUARD_TOK_DQUOTE; continue; }
        if (c == '\'') { st = GUARD_TOK_SQUOTE; continue; }
        if (c == '\\') { st = GUARD_TOK_ESCAPE; continue; }
        if (c == '#' && blen == 0) {
            break;                       /* comment to end of line */
        }
        if (isspace((unsigned char)c)) {
            if (blen) {
                buf[blen] = '\0';
                if (tcount >= max_tokens) { goto out; }
                tokens[tcount] = strdup(buf);
                if (!tokens[tcount]) { goto out; }
                tcount++;
                blen = 0;
            }
            continue;
        }
        GUARD_TOK_APPEND(c);
    }

    if (st == GUARD_TOK_DQUOTE || st == GUARD_TOK_SQUOTE) {
        rc = -2;                         /* unterminated quote */
        goto out;
    }
    if (blen) {
        buf[blen] = '\0';
        if (tcount >= max_tokens) { goto out; }
        tokens[tcount] = strdup(buf);
        if (!tokens[tcount]) { goto out; }
        tcount++;
    }

    rc = tcount;
out:
    if (rc < 0) {
        guard_free_tokens(tokens, tcount);
        tcount = 0;
    }
    free(buf);
#undef GUARD_TOK_APPEND
    return rc;
}

/* Parse one key=value condition token into a rule.  Returns 0 on
 * success, -1 on a malformed or unknown condition (the whole line is
 * then rejected at load time — a typo must never silently widen or drop
 * a constraint). */
static int guard_parse_condition(const char *tok, guard_rule *r,
                                 int lineno, const char *path)
{
    const char *eq = strchr(tok, '=');
    const char *val;
    size_t klen;
    guard_field_kind kind;
    char *name_lc = NULL;
    guard_condition *c;
    guard_condition *nc;
    int ncap;

    if (!eq || eq == tok) {
        php_error_docref(NULL, E_WARNING,
            "guard: malformed condition '%s' on line %d of %s "
            "(expected field=pattern)", tok, lineno, path);
        return -1;
    }
    klen = (size_t)(eq - tok);
    val  = eq + 1;
    if (*val == '\0') {
        php_error_docref(NULL, E_WARNING,
            "guard: empty pattern for field '%.*s' on line %d of %s",
            (int)klen, tok, lineno, path);
        return -1;
    }

    if (klen == 6 && memcmp(tok, "header", 6) == 0) {
        kind = GUARD_FIELD_HEADER_ANY;
    } else if (klen > 7 && memcmp(tok, "header.", 7) == 0) {
        size_t i;
        kind = GUARD_FIELD_HEADER_NAMED;
        name_lc = malloc(klen - 7 + 1);
        if (!name_lc) {
            return -1;
        }
        for (i = 7; i < klen; i++) {
            char ch = tok[i];
            name_lc[i - 7] =
                (ch == '_') ? '-' : (char)tolower((unsigned char)ch);
        }
        name_lc[klen - 7] = '\0';
        /* Real $_SERVER keys never contain glob metacharacters. */
        if (strpbrk(name_lc, "*?[]") != NULL) {
            php_error_docref(NULL, E_WARNING,
                "guard: header name '%s' on line %d of %s contains glob "
                "metacharacters; condition can never match",
                name_lc, lineno, path);
            free(name_lc);
            return -1;
        }
    } else if (klen == 10 && memcmp(tok, "user_agent", 10) == 0) {
        kind = GUARD_FIELD_USER_AGENT;
    } else if (klen == 4 && memcmp(tok, "file", 4) == 0) {
        kind = GUARD_FIELD_FILE;
    } else if (klen == 14 && memcmp(tok, "backtrace_file", 14) == 0) {
        kind = GUARD_FIELD_BT_FILE;
    } else {
        php_error_docref(NULL, E_WARNING,
            "guard: unknown field '%.*s' on line %d of %s (supported: "
            "header, header.<Name>, user_agent, file, backtrace_file)",
            (int)klen, tok, lineno, path);
        return -1;
    }

    if (r->condition_count >= r->condition_cap) {
        ncap = r->condition_cap ? r->condition_cap * 2 : 4;
        nc = realloc(r->conditions, sizeof(guard_condition) * ncap);
        if (!nc) {
            free(name_lc);
            return -1;
        }
        r->conditions = nc;
        r->condition_cap = ncap;
    }
    c = &r->conditions[r->condition_count++];
    memset(c, 0, sizeof(*c));
    c->kind = kind;
    c->header_name_lc = name_lc;
    c->pattern = strdup(val);
    if (!c->pattern) {
        r->condition_count--;
        free(name_lc);
        php_error_docref(NULL, E_WARNING,
            "guard: out of memory parsing condition on line %d of %s",
            lineno, path);
        return -1;
    }
    if (strcmp(val, "*") == 0) {
        c->match_all = 1;                /* explicit "*" -> no-op */
    }
    return 0;
}

/* Which context fields the loaded rules/whitelist actually need.
 * Conditions with match_all=1 never force extraction. */
static void guard_update_need_flags(void)
{
    int i, j;

    guard_need_headers = 0;
    guard_need_bt_file = 0;
    for (i = 0; i < rules_count; i++) {
        for (j = 0; j < rules[i].condition_count; j++) {
            guard_condition *c = &rules[i].conditions[j];
            if (c->match_all) continue;
            if (c->kind == GUARD_FIELD_HEADER_ANY ||
                c->kind == GUARD_FIELD_HEADER_NAMED ||
                c->kind == GUARD_FIELD_USER_AGENT) {
                atomic_store_explicit(&guard_need_headers, 1, memory_order_relaxed);
            }
            if (c->kind == GUARD_FIELD_BT_FILE) {
                atomic_store_explicit(&guard_need_bt_file, 1, memory_order_relaxed);
            }
        }
    }
    for (i = 0; i < whitelist_count; i++) {
        for (j = 0; j < whitelist[i].condition_count; j++) {
            guard_condition *c = &whitelist[i].conditions[j];
            if (c->match_all) continue;
            if (c->kind == GUARD_FIELD_HEADER_ANY ||
                c->kind == GUARD_FIELD_HEADER_NAMED ||
                c->kind == GUARD_FIELD_USER_AGENT) {
                atomic_store_explicit(&guard_need_headers, 1, memory_order_relaxed);
            }
            if (c->kind == GUARD_FIELD_BT_FILE) {
                atomic_store_explicit(&guard_need_bt_file, 1, memory_order_relaxed);
            }
        }
    }
}

static void guard_hdr_map_dtor(zval *el)
{
    zend_string_release(Z_STR_P(el));
}

/* Display form of an HTTP_* server key suffix: "USER_AGENT" ->
 * "User-Agent".  Only used for the serialized blob. */
/* All-lowercase so blob patterns agree with named-header lookups. */
static void guard_header_display_name(const char *raw, size_t rawlen,
                                      char *out, size_t outsz)
{
    size_t o = 0;
    size_t i;

    for (i = 0; i < rawlen && o + 1 < outsz; i++) {
        char ch = (raw[i] == '_') ? '-' : (char)tolower((unsigned char)raw[i]);
        out[o++] = ch;
    }
    out[o] = '\0';
}

/* Build the per-request header blob ("Name: value\n...") and the
 * lowercase-name map used by header.<Name>=... lookups.  Built lazily on
 * the first header condition evaluation and cached for the whole request
 * — never scan the raw _SERVER per condition. */
static void guard_headers_build(void)
{
    zval *server;
    smart_str blob = {0};
    HashTable *map;
    zend_string *k;
    zval *v;

    if (GUARD_G(hdr_built)) {
        return;
    }
    GUARD_G(hdr_built) = 1;

    ensure_server_loaded();
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (!server || Z_TYPE_P(server) != IS_ARRAY) {
        return;
    }

    map = emalloc(sizeof(HashTable));
    zend_hash_init(map, 8, NULL, guard_hdr_map_dtor, 0);

    ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(server), k, v) {
        const char *kn;
        const char *suffix;
        size_t knlen, suflen, lo = 0, i;
        char lc[256];
        char disp[256];

        if (!k || Z_TYPE_P(v) != IS_STRING) {
            continue;
        }
        kn = ZSTR_VAL(k);
        knlen = ZSTR_LEN(k);

        if (knlen > 5 && memcmp(kn, "HTTP_", 5) == 0) {
            suffix = kn + 5;
            suflen = knlen - 5;
        } else if (knlen == 12 && memcmp(kn, "CONTENT_TYPE", 12) == 0) {
            suffix = kn;
            suflen = 12;
        } else if (knlen == 14 && memcmp(kn, "CONTENT_LENGTH", 14) == 0) {
            suffix = kn;
            suflen = 14;
        } else {
            continue;
        }
        if (suflen == 0 || suflen >= sizeof(lc)) {
            continue;
        }

        for (i = 0; i < suflen; i++) {
            char ch = (suffix[i] == '_') ? '-' : suffix[i];
            lc[lo++] = (char)tolower((unsigned char)ch);
        }
        lc[lo] = '\0';

        guard_header_display_name(suffix, suflen, disp, sizeof(disp));

        smart_str_appendl(&blob, disp, strlen(disp));
        smart_str_appendl(&blob, ": ", 2);
        /* Strip CR/LF so one blob line is always exactly one line. */
        {
            const char *val = ZSTR_VAL(Z_STR_P(v));
            size_t vlen = ZSTR_LEN(Z_STR_P(v));
            for (size_t j = 0; j < vlen; j++) {
                char ch = val[j];
                if (ch != '\n' && ch != '\r') {
                    smart_str_appendc(&blob, ch);
                }
            }
        }
        smart_str_appendc(&blob, '\n');

        {
            zval tmp;
            ZVAL_STR(&tmp, zend_string_init(ZSTR_VAL(Z_STR_P(v)),
                                            ZSTR_LEN(Z_STR_P(v)), 0));
            zend_hash_str_update(map, lc, lo, &tmp);
        }
    } ZEND_HASH_FOREACH_END();

    smart_str_0(&blob);
    GUARD_G(hdr_blob) = blob.s ? blob.s : ZSTR_EMPTY_ALLOC();
    GUARD_G(hdr_map)  = map;
}

/* Call context for field matching.  The expensive parts (headers) are
 * cached per request; file comes from the same nearest-user-frame walk
 * the logger uses; backtrace_file from the nearest backtrace frame. */
typedef struct {
    const char *file;            /* executed file, "(unknown)" fallback */
    const char *user_agent;      /* raw User-Agent or NULL */
    const char *backtrace_file;  /* nearest backtrace frame file or NULL */
    char        bt_file_buf[4096];
} guard_match_ctx;

static const char *guard_backtrace_file(char *buf, size_t buflen)
{
    zval bt;
    const char *found = NULL;

    zend_fetch_debug_backtrace(&bt, 0, DEBUG_BACKTRACE_IGNORE_ARGS, 5);
    if (Z_TYPE(bt) == IS_ARRAY) {
        zval *frame;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL(bt), frame) {
            zval *fl;
            if (Z_TYPE_P(frame) != IS_ARRAY) {
                continue;
            }
            fl = zend_hash_str_find(Z_ARRVAL_P(frame),
                                    "file", sizeof("file") - 1);
            if (fl && Z_TYPE_P(fl) == IS_STRING) {
                found = ZSTR_VAL(Z_STR_P(fl));
                break;
            }
        } ZEND_HASH_FOREACH_END();
    }
    if (!found) {
        zval_ptr_dtor(&bt);
        return NULL;
    }
    snprintf(buf, buflen, "%s", found);
    zval_ptr_dtor(&bt);
    return buf;
}

static void guard_ctx_init(guard_match_ctx *ctx,
                           zend_execute_data *execute_data,
                           const char *alt_file)
{
    const char *file = alt_file;

    if (!file) {
        /* Walk up to the nearest USER frame (same loop as the logger). */
        zend_execute_data *ex = execute_data;
        while (ex) {
            if (ex->func && ex->func->type == ZEND_USER_FUNCTION &&
                ex->func->op_array.filename) {
                file = ZSTR_VAL(ex->func->op_array.filename);
                break;
            }
            ex = ex->prev_execute_data;
        }
    }
    ctx->file = file ? file : "(unknown)";

    ctx->user_agent     = NULL;
    ctx->backtrace_file = NULL;

    if (atomic_load_explicit(&guard_need_headers, memory_order_relaxed)) {
        /* _SERVER may not be materialized yet (first hook of a request);
         * force the auto-global binding before reading it. */
        ensure_server_loaded();
        zend_string *ua = get_server_var("HTTP_USER_AGENT");
        ctx->user_agent = ua ? ZSTR_VAL(ua) : NULL;
    }
    if (atomic_load_explicit(&guard_need_bt_file, memory_order_relaxed)) {
        ctx->backtrace_file = guard_backtrace_file(ctx->bt_file_buf,
                                                   sizeof(ctx->bt_file_buf));
    }
}

/* Resolve one condition's field value from the current context.  NULL
 * means "field not available" (a non-"*" condition then fails). */
static const char *guard_ctx_field(const guard_condition *c,
                                   guard_match_ctx *ctx)
{
    switch (c->kind) {
        case GUARD_FIELD_FILE:
            return ctx->file;
        case GUARD_FIELD_BT_FILE:
            return ctx->backtrace_file;
        case GUARD_FIELD_USER_AGENT:
            return ctx->user_agent;
        case GUARD_FIELD_HEADER_ANY: {
            if (!guard_need_headers) {
                return NULL;
            }
            guard_headers_build();
            return GUARD_G(hdr_blob) ? ZSTR_VAL(GUARD_G(hdr_blob)) : NULL;
        }
        case GUARD_FIELD_HEADER_NAMED: {
            zval *v;
            if (!guard_need_headers || !c->header_name_lc) {
                return NULL;
            }
            guard_headers_build();
            if (!GUARD_G(hdr_map)) {
                return NULL;
            }
            v = zend_hash_str_find(GUARD_G(hdr_map), c->header_name_lc,
                                   strlen(c->header_name_lc));
            return (v && Z_TYPE_P(v) == IS_STRING) ? ZSTR_VAL(Z_STR_P(v))
                                                   : NULL;
        }
    }
    return NULL;
}

static int guard_condition_match(const guard_condition *c,
                                 guard_match_ctx *ctx)
{
    const char *value;

    if (c->match_all) {
        return 1;                        /* explicit "*" -> no-op */
    }
    value = guard_ctx_field(c, ctx);
    if (!value) {
        return 0;                        /* required field missing */
    }
    /* No FNM_PATHNAME: "*" also matches '/' inside paths.  Values are
     * matched case-sensitively. */
    return fnmatch(c->pattern, value, 0) == 0;
}

/* Args regex + every field condition of one rule/whitelist entry.  The
 * caller has already matched the function name. */
static int guard_rule_matches(const guard_rule *r, const char *args_str,
                              guard_match_ctx *ctx)
{
    int i;

    if (!r->regex_ok) {
        return 0;
    }
    if (!r->is_wildcard &&
        regexec(&r->regex, args_str, 0, NULL, 0) != 0) {
        return 0;
    }
    for (i = 0; i < r->condition_count; i++) {
        if (!guard_condition_match(&r->conditions[i], ctx)) {
            return 0;
        }
    }
    return 1;
}

static void guard_load_file(const char *path,
                               guard_rule **arr, int *cnt, int *cap)
{
    if (!path || !*path) return;

    zend_long want_uid = guard_resolve_owner(GUARD_G(policy_owner));
    zend_long want_gid = guard_resolve_group(GUARD_G(policy_group));

    if (want_uid == -2 || want_gid == -2) {
        php_error_docref(NULL, E_WARNING,
            "guard: rules owner/group cannot be resolved; refusing to load '%s'",
            path);
        return;
    }

    int fd;
    struct stat st;
    if (guard_open_secure_file(path, want_uid, want_gid, &fd, &st) != 0) {
        return;
    }

    if (st.st_size < 0 || st.st_size > 4 * 1024 * 1024) {
        php_error_docref(NULL, E_WARNING,
            "guard: rules file '%s' exceeds size limit", path);
        close(fd);
        return;
    }

    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return;
    }

    char *line = NULL;
    size_t linecap = 0;
    ssize_t nread;
    int lineno = 0;
    char *tokens[GUARD_MAX_RULE_TOKENS];

    while ((nread = getline(&line, &linecap, fp)) != -1) {
        lineno++;
        size_t len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
            line[--len] = 0;
        if (len == 0) continue;

        /* A bare word with no separator is not a rule (historic
         * behaviour: no <TAB|space> separator -> skipped). */
        if (strpbrk(line, " \t") == NULL) continue;

        int nt = guard_tokenize_rule(line, tokens, GUARD_MAX_RULE_TOKENS);
        if (nt > GUARD_MAX_RULE_TOKENS) {
            php_error_docref(NULL, E_WARNING,
                "guard: line %d of %s has %d tokens (conditions capped at %d); "
                "pattern portion will be joined, excess conditions rejected",
                lineno, path, nt, GUARD_MAX_RULE_TOKENS);
        }

        if (nt < 0) {
            php_error_docref(NULL, E_WARNING,
                "guard: %s on line %d of %s; rule ignored",
                nt == -2 ? "unterminated quote"
                         : "token too long or out of memory",
                lineno, path);
            continue;
        }
        if (nt == 0) continue;           /* comment-only line */

        /* Locate the first real condition token (carries '=').  Tokens
         * before it that carry no '=' continue the unquoted pattern:
         * the legacy format treated the whole rest of the line (spaces
         * included) as the pattern, so unquoted legacy rules keep
         * working.  Once a real condition appears, later tokens must be
         * conditions too. */
        int cond_start = nt;
        for (int i = 2; i < nt; i++) {
            if (strchr(tokens[i], '=') != NULL) {
                cond_start = i;
                break;
            }
        }

        /* Build the argument pattern: tokens[1] plus legacy continuations
         * joined with single spaces. */
        /* Reject the common typo of writing a condition as the second
         * token (forgetting the args pattern). A known-field LHS must
         * never be compiled as an args regex. */
        if (nt >= 2) {
            const char *t1 = tokens[1];
            const char *eq = strchr(t1, '=');
            if (eq && eq != t1) {
                size_t klen = (size_t)(eq - t1);
                int looks_like_field = 0;
                if ((klen == 6  && memcmp(t1, "header", 6) == 0) ||
                    (klen > 7   && memcmp(t1, "header.", 7) == 0) ||
                    (klen == 10 && memcmp(t1, "user_agent", 10) == 0) ||
                    (klen == 4  && memcmp(t1, "file", 4) == 0) ||
                    (klen == 14 && memcmp(t1, "backtrace_file", 14) == 0) ||
                    (klen == 6  && memcmp(t1, "action", 6) == 0)) {
                    looks_like_field = 1;
                }
                if (looks_like_field) {
                    php_error_docref(NULL, E_WARNING,
                        "guard: line %d of %s looks like a condition "
                        "('%s') used as the args pattern; did you mean "
                        "'%s * %s'? rule ignored",
                        lineno, path, t1, tokens[0], t1);
                    guard_free_tokens(tokens, nt);
                    continue;
                }
            }
        }
        size_t plen = (nt >= 2) ? strlen(tokens[1]) : 0;
        char *patbuf = malloc(plen + 1);
        if (!patbuf) {
            guard_free_tokens(tokens, nt);
            continue;
        }
        if (nt >= 2) {
            memcpy(patbuf, tokens[1], plen + 1);
        } else {
            patbuf[0] = '\0';            /* "func<ws>" -> empty pattern */
        }
        int oom = 0;
        for (int i = 2; i < cond_start; i++) {
            size_t tl = strlen(tokens[i]);
            char *np = realloc(patbuf, plen + 1 + tl + 1);
            if (!np) { oom = 1; break; }
            patbuf = np;
            patbuf[plen] = ' ';
            memcpy(patbuf + plen + 1, tokens[i], tl + 1);
            plen += 1 + tl;
        }
        if (oom) {
            free(patbuf);
            guard_free_tokens(tokens, nt);
            continue;
        }

        if (*cnt >= *cap) {
            *cap = *cap ? *cap * 2 : 64;
            guard_rule *narr = realloc(*arr, sizeof(guard_rule) * (*cap));
            if (!narr) {
                free(patbuf);
                guard_free_tokens(tokens, nt);
                php_error_docref(NULL, E_WARNING,
                    "guard: out of memory loading '%s'; rule ignored", path);
                continue;
            }
            *arr = narr;
        }
        guard_rule *r = &(*arr)[*cnt];
        memset(r, 0, sizeof(*r));
        r->function_name = strdup(tokens[0]);
        r->pattern       = patbuf;
        if (!r->function_name) {
            guard_rule_clear(r);
            guard_free_tokens(tokens, nt);
            continue;
        }

        /* Warn on whitelist entries keyed on client-controlled fields.
         * Headers and User-Agent are attacker-supplied; a whitelist match
         * on them is a full bypass by construction. */
        if (arr == &whitelist) {
            for (int j = 0; j < r->condition_count; j++) {
                guard_field_kind k = r->conditions[j].kind;
                if (k == GUARD_FIELD_HEADER_ANY ||
                    k == GUARD_FIELD_HEADER_NAMED ||
                    k == GUARD_FIELD_USER_AGENT) {
                    php_error_docref(NULL, E_WARNING,
                        "guard: whitelist entry on line %d of %s uses "
                        "client-controlled header/user_agent condition; "
                        "any request can spoof it",
                        lineno, path);
                    break;
                }
            }
        }

        int cond_fail = 0;
        for (int i = cond_start; i < nt; i++) {
            if (i > cond_start && strchr(tokens[i], '=') == NULL) {
                php_error_docref(NULL, E_WARNING,
                    "guard: stray token '%s' after field conditions on "
                    "line %d of %s; quote patterns containing spaces",
                    tokens[i], lineno, path);
                cond_fail = 1;
                break;
            }
            /* Per-rule action: "action=log" downgrades a matching rule to
             * log-only (staged rollout from log to block_pattern without
             * gambling the whole ruleset).  "action=block" is the default.
             * Anything else rejects the line. */
            if (strncmp(tokens[i], "action=", 7) == 0) {
                const char *aval = tokens[i] + 7;
                if (strcmp(aval, "log") == 0) {
                    r->action_log = 1;
                } else if (strcmp(aval, "block") == 0) {
                    r->action_log = 0;
                } else {
                    php_error_docref(NULL, E_WARNING,
                        "guard: unknown action '%s' on line %d of %s "
                        "(supported: log, block); rule ignored",
                        aval, lineno, path);
                    cond_fail = 1;
                }
                continue;
            }
            if (guard_parse_condition(tokens[i], r, lineno, path) != 0) {
                cond_fail = 1;
                break;
            }
        }
        if (cond_fail) {
            /* Reject the whole line: a typo'd or malformed condition must
             * never silently widen or drop a constraint. */
            guard_rule_clear(r);
            guard_free_tokens(tokens, nt);
            continue;
        }

        if (r->pattern[0] == '\0' || strcmp(r->pattern, "*") == 0) {
            r->is_wildcard = 1; r->regex_ok = 1;
        } else if (regcomp(&r->regex, r->pattern,
                           REG_EXTENDED | REG_NOSUB) == 0) {
            r->regex_ok = 1;
        } else {
            r->regex_ok = 0;
            php_error_docref(NULL, E_WARNING,
                "guard: failed to compile regex on line %d of %s: function='%s' pattern='%s'",
                lineno, path, r->function_name, r->pattern);
        }
        (*cnt)++;
        guard_free_tokens(tokens, nt);
    }
    if (line) free(line);
    fclose(fp);
}

/* Free rule_indices payloads stored in by_func_hash.
 * Called by zend_hash_destroy via the dtor registered at init. */
static void guard_rule_indices_dtor(zval *el)
{
    rule_indices *ri = Z_PTR_P(el);
    if (ri) {
        free(ri->indices);
        free(ri);
    }
}

static void guard_build_hash(void)
{
    if (rules_count < GUARD_HASH_THRESHOLD) return;

    for (int i = 0; i < rules_count; i++) {
        if (strcmp(rules[i].function_name, "*") == 0) {
            /* wildcard rules require linear scan */
            return;
        }
    }

    zend_hash_init(&by_func_hash, rules_count * 2, NULL, guard_rule_indices_dtor, 0);
    for (int i = 0; i < rules_count; i++) {
        const char *fn = rules[i].function_name;
        size_t fnlen = strlen(fn);
        rule_indices *ri = zend_hash_str_find_ptr(&by_func_hash, fn, fnlen);
        if (!ri) {
            ri = calloc(1, sizeof(rule_indices));
            zend_hash_str_add_ptr(&by_func_hash, fn, fnlen, ri);
        }
        if (ri->count >= ri->cap) {
            ri->cap = ri->cap ? ri->cap * 2 : 4;
            ri->indices = realloc(ri->indices, sizeof(int) * ri->cap);
        }
        ri->indices[ri->count++] = i;
    }
    by_func_hash_valid = 1;
}

static void guard_apply_dir_policy(void)
{
    const char *script = SG(request_info).path_translated;
    if (!script || !*script || guard_dir_policy_count == 0) {
        return;
    }

    char *resolved = realpath(script, NULL);
    if (!resolved) {
        return;
    }

    for (int i = 0; i < guard_dir_policy_count; i++) {
        guard_dir_policy *p = &guard_dir_policies[i];
        if (strncmp(resolved, p->path, p->path_len) == 0 &&
            (resolved[p->path_len] == '/' ||
             resolved[p->path_len] == '\0'))
        {
            if (p->mode != GUARD_MODE_INHERIT) {
                GUARD_G(mode) = p->mode;
            }
            if (p->allow_log_file) {
                GUARD_G(allow_log_file) = p->allow_log_file;
            }
            break;
        }
    }

    free(resolved);
}

static void guard_free_dir_policies(void)
{
    for (int i = 0; i < guard_dir_policy_count; i++) {
        free(guard_dir_policies[i].path);
        free(guard_dir_policies[i].allow_log_file);
        free(guard_dir_policies[i].source);
    }
    free(guard_dir_policies);
    guard_dir_policies = NULL;
    guard_dir_policy_count = 0;
}

static void guard_load_rules(void)
{
    GUARD_LOCK();
    guard_free_rules();
    guard_load_file(GUARD_G(rules_file),     &rules,     &rules_count,     &rules_cap);
    guard_load_file(GUARD_G(whitelist_file), &whitelist, &whitelist_count, &whitelist_cap);
    guard_update_need_flags();

    guard_include_rules_present = 0;
    for (int i = 0; i < rules_count; i++) {
        if (strcmp(rules[i].function_name, "include") == 0) {
            guard_include_rules_present = 1;
            break;
        }
    }

    guard_build_hash();
    GUARD_UNLOCK();
}

static int guard_whitelist_allows(const char *func_name, const char *args_str,
                                  guard_match_ctx *ctx)
{
    for (int i = 0; i < whitelist_count; i++) {
        guard_rule *w = &whitelist[i];
        /* Exact name or "*" (any function).  Conditions and the args
         * pattern decide the rest. */
        if (strcmp(w->function_name, func_name) != 0 &&
            strcmp(w->function_name, "*") != 0) {
            continue;
        }
        if (guard_rule_matches(w, args_str, ctx)) {
            return 1;
        }
    }
    return 0;
}

/* store a private copy of the matched-rule text.  Previously the
 * pointer handed to the caller went straight into rules[].pattern, which a
 * concurrent rule reload (RINIT mtime auto-reload or guard_reload()) frees
 * in another ZTS thread while the caller is still writing it to the log or
 * formatting the error message — a use-after-free read.  Ownership: the
 * caller receives a malloc'd string (possibly "") or NULL on allocation
 * failure and must free() it; every call site already NULL-checks. */
static void guard_rule_set(char **slot, const char *s)
{
    char *copy;

    if (!slot) {
        return;
    }
    copy = strdup(s ? s : "");
    if (!copy) {
        return;                      /* keep the previous value on OOM */
    }
    free(*slot);
    *slot = copy;
}

/* Scan the loaded rules for func_name/args_str.  Caller must hold
 * GUARD_LOCK().  Returns 1 when a blocking rule matched.  rule_out (may be
 * NULL) receives the rule text to report: the blocking pattern when a
 * blocking rule matched, else the first matching action=log rule's
 * pattern, else the empty string the caller pre-set.  Shared by the
 * block_pattern verdict and the mode=log classification so both channels
 * report the same rule text for the same call. */
static int guard_scan_rules(const char *func_name, const char *args_str,
                            guard_match_ctx *ctx, char **rule_out)
{
    int blocked = 0;
    char *log_rule = NULL;   /* first matched action=log rule text */

    if (by_func_hash_valid) {
        rule_indices *ri = zend_hash_str_find_ptr(&by_func_hash,
                                                  func_name, strlen(func_name));
        if (ri) {
            for (int i = 0; i < ri->count; i++) {
                int idx = ri->indices[i];
                if (idx < 0 || idx >= rules_count) continue;
                guard_rule *r = &rules[idx];
                if (guard_rule_matches(r, args_str, ctx)) {
                    if (r->action_log) {
                        if (!log_rule) {
                            log_rule = strdup(r->pattern ?
                                              r->pattern : "");
                        }
                        continue;   /* fail-safe: keep scanning; a matching
                                     * blocking rule still blocks below. */
                    }
                    guard_rule_set(rule_out, r->pattern);
                    blocked = 1;
                    break;
                }
            }
        }
    } else {
        for (int i = 0; i < rules_count; i++) {
             if (strcmp(rules[i].function_name, func_name) != 0 &&
                 strcmp(rules[i].function_name, "*") != 0) {
                 continue;
             }
            if (guard_rule_matches(&rules[i], args_str, ctx)) {
                if (rules[i].action_log) {
                    if (!log_rule) {
                        log_rule = strdup(rules[i].pattern ?
                                          rules[i].pattern : "");
                    }
                    continue;       /* same fail-safe ordering */
                }
                guard_rule_set(rule_out, rules[i].pattern);
                blocked = 1;
                break;
            }
        }
    }

    /* action=log downgrades only when nothing blocking matched: a
     * blocking rule wins regardless of file order.  The matched log
     * rule's text is reported so the operator sees the staged decision. */
    if (!blocked && log_rule) {
        guard_rule_set(rule_out, log_rule);
    }
    if (log_rule) {
        free(log_rule);
    }
    return blocked;
}

static int guard_check_block(const char *func_name, const char *args_str,
                                char **matched_rule,
                                guard_match_ctx *ctx)
{
    if (matched_rule) *matched_rule = NULL;
    guard_rule_set(matched_rule, "");
    zend_long mode = GUARD_G(mode);

    /* none / disabled — completely skip all checking and logging decisions */
    if (mode == GUARD_MODE_NONE) return 0;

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

static void guard_format_backtrace(smart_str *out)
{
    zval bt;
    zend_fetch_debug_backtrace(&bt, 0, DEBUG_BACKTRACE_IGNORE_ARGS, 5);
    if (Z_TYPE(bt) != IS_ARRAY) { zval_ptr_dtor(&bt); return; }

    int i = 0;
    zval *frame;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL(bt), frame) {
        if (i > 0) smart_str_appendl(out, " >> ", 4);
        if (Z_TYPE_P(frame) == IS_ARRAY) {
            zval *f  = zend_hash_str_find(Z_ARRVAL_P(frame), "function", sizeof("function")-1);
            zval *fl = zend_hash_str_find(Z_ARRVAL_P(frame), "file", sizeof("file")-1);
            zval *ln = zend_hash_str_find(Z_ARRVAL_P(frame), "line", sizeof("line")-1);
            if (f && Z_TYPE_P(f) == IS_STRING) smart_str_append(out, Z_STR_P(f));
            smart_str_appendc(out, '@');
            if (fl && Z_TYPE_P(fl) == IS_STRING) smart_str_append(out, Z_STR_P(fl));
            if (ln && Z_TYPE_P(ln) == IS_LONG) {
                smart_str_appendc(out, ':');
                smart_str_append_long(out, Z_LVAL_P(ln));
            }
        }
        i++;
    } ZEND_HASH_FOREACH_END();
    zval_ptr_dtor(&bt);
}

static void ensure_server_loaded(void)
{
    zend_string *k = zend_string_init("_SERVER", sizeof("_SERVER") - 1, 0);
    zend_is_auto_global(k);
    zend_string_release(k);
}

/* --------------------------------------------------------------------- */
/* Request-variable capture for BLOCK lines (guard.log_request_vars)      */
/* --------------------------------------------------------------------- */

static void guard_ensure_request_vars(void)
{
    static const char *names[] = { "_GET", "_POST", "_COOKIE" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        zend_string *k = zend_string_init(names[i], strlen(names[i]), 0);
        zend_is_auto_global(k);
        zend_string_release(k);
    }
}

/* Fail-safe key test: a key longer than the buffer (or containing a
 * secret-looking word after lowercasing) is treated as secret. */
static zend_bool guard_key_is_secret(const char *key, size_t len)
{
    static const char *words[] = {
        "password", "passwd", "pwd", "pass", "secret", "token",
        "apikey", "api_key", "auth", "authorization", "credential",
        "private", NULL
    };
    char lc[256];

    if (len == 0 || len >= sizeof(lc)) {
        return 1;                      /* too long to inspect: redact */
    }
    for (size_t i = 0; i < len; i++) {
        lc[i] = (char)tolower((unsigned char)key[i]);
    }
    lc[len] = '\0';
    for (int i = 0; words[i]; i++) {
        if (strstr(lc, words[i]) != NULL) {
            return 1;
        }
    }
    return 0;
}

static void guard_append_request_vars(smart_str *out)
{
    static const struct { const char *label; int track; } tracks[] = {
        { "GET",    TRACK_VARS_GET },
        { "POST",   TRACK_VARS_POST },
        { "COOKIE", TRACK_VARS_COOKIE },
    };
    zend_bool any = 0;

    guard_ensure_request_vars();

    for (size_t t = 0; t < sizeof(tracks) / sizeof(tracks[0]); t++) {
        /* Two sources, one pick: the global symbol table entry (what
         * userland code actually sees — always current, including CLI
         * tests and any script that rebuilt a superglobal), falling
         * back to PG(http_globals) (where the SAPI parses request data
         * into).  On web SAPIs both point at the same array. */
        char symname[8];
        snprintf(symname, sizeof(symname), "_%s", tracks[t].label);
        zval *g = zend_hash_str_find(&EG(symbol_table), symname,
                                     strlen(symname));
        if (!g || Z_TYPE_P(g) != IS_ARRAY ||
            zend_hash_num_elements(Z_ARRVAL_P(g)) == 0) {
            g = &PG(http_globals)[tracks[t].track];
        }
        if (!g || Z_TYPE_P(g) != IS_ARRAY ||
            zend_hash_num_elements(Z_ARRVAL_P(g)) == 0) {
            continue;
        }
        if (any) {
            smart_str_appendc(out, ' ');
        }
        any = 1;
        smart_str_appendl(out, tracks[t].label, strlen(tracks[t].label));
        smart_str_appendc(out, '[');

        zend_string *k;
        zval *v;
        int n = 0;
        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(g), k, v) {
            if (n > 0) {
                smart_str_appendl(out, ", ", 2);
            }
            if (n >= 16) {
                smart_str_appendl(out, "...", 3);
                break;
            }
            ZVAL_DEREF(v);
            if (k && guard_key_is_secret(ZSTR_VAL(k), ZSTR_LEN(k))) {
                smart_str_append(out, k);
                smart_str_appendl(out, "=***", 4);
            } else {
                if (k) {
                    smart_str_append(out, k);
                    smart_str_appendc(out, '=');
                }
                switch (Z_TYPE_P(v)) {
                    case IS_STRING:
                        smart_str_append(out, Z_STR_P(v));
                        break;
                    case IS_LONG:
                        smart_str_append_long(out, Z_LVAL_P(v));
                        break;
                    case IS_DOUBLE:
                        guard_append_double(out, Z_DVAL_P(v),
                                            (int) PG(serialize_precision), 1);
                        break;
                    case IS_TRUE:
                        smart_str_appendl(out, "true", 4);
                        break;
                    case IS_FALSE:
                        smart_str_appendl(out, "false", 5);
                        break;
                    case IS_NULL:
                        smart_str_appendl(out, "null", 4);
                        break;
                    default:
                        smart_str_appendl(out, "<value>", 7);
                        break;
                }
            }
            n++;
        } ZEND_HASH_FOREACH_END();
        smart_str_appendc(out, ']');
    }
}

/* --------------------------------------------------------------------- */
/* Cached log streams (guard_log_get)                                     */
/*                                                                       */
/* guard_open_log() + fclose() per written line costs open+fstat+write-   */
/* close (>= 3 syscalls + a new descriptor per line).  The fd is cached   */
/* per log path instead, and revalidated against the path's identity      */
/* (dev, ino) at most once per second so rotation styles are picked up:   */
/*   - logrotate "create": new inode -> detected within ~1 s, reopened.   */
/*   - copytruncate: same inode, size reset -> the per-write fstat size   */
/*     cap resumes writes immediately.                                   */
/* Writes between a rename and the next revalidation land in the         */
/* already-rotated file (data preserved, just in the old file).          */
/* --------------------------------------------------------------------- */

typedef struct {
    FILE  *fp;          /* cached append stream, or NULL */
    char  *path;        /* malloc'd copy of the path fp belongs to */
    time_t last_check;  /* when the path identity was last verified */
} guard_log_cache;

static guard_log_cache guard_log_caches[2] = {{0, NULL, 0}, {0, NULL, 0}};
/* index 0: guard.log_file, index 1: guard.allow_log_file */

static FILE *guard_open_log(const char *path)
{
    if (!path || !*path || path[0] != '/') {
        return NULL;
    }

    int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif

    int fd = open(path, flags, 0640);
    if (fd < 0) {
        /* one-shot warning.  A permission problem (e.g. a
         * logrotate "create" line with the wrong owner) must not silently
         * disable guard logging for the lifetime of the process — the
         * operator has to see it somewhere, and the PHP error log is the
         * only channel left when the guard log itself is unwritable. */
        static zend_bool open_warned = 0;
        if (!open_warned) {
            open_warned = 1;
            php_error_docref(NULL, E_WARNING,
                "guard: cannot open log file '%s': %s; guard logging is "
                "disabled until the file can be opened",
                path, strerror(errno));
        }
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }

    if (GUARD_G(max_log_size) > 0 &&
        st.st_size > (off_t)GUARD_G(max_log_size)) {
        static zend_bool warned = 0;
        if (!warned) {
            php_error_docref(NULL, E_WARNING,
                "guard: log file '%s' size %lld exceeds guard.max_log_size "
                "(%lld); skipping writes until the file is rotated",
                path, (long long)st.st_size,
                (long long)GUARD_G(max_log_size));
            warned = 1;
        }
        close(fd);
        return NULL;
    }

    FILE *fp = fdopen(fd, "a");
    if (!fp) {
        close(fd);
    }
    return fp;
}

/* Fetch the cached append stream for one log path, opening (or
 * re-opening) as needed.  Caller must hold GUARD_LOG_LOCK().  Returns
 * NULL when this write must be skipped (unwritable, oversized, or the
 * path is empty/relative). */
static FILE *guard_log_get(const char *path, guard_log_cache *cache)
{
    if (!path || !*path || path[0] != '/') {
        return NULL;
    }

    zend_bool same = cache->path && strcmp(cache->path, path) == 0;

    if (!same || !cache->fp) {
        /* Different path (allow-log switched by policy), first use, or
         * the previous open failed: (re)open and remember it. */
        if (cache->fp) {
            fclose(cache->fp);
            cache->fp = NULL;
        }
        char *copy = strdup(path);
        if (!copy) {
            return NULL;                 /* OOM: skip the write */
        }
        free(cache->path);
        cache->path = copy;
        /* One failed open keeps fp NULL; the next write retries (the
         * one-shot warning inside guard_open_log still applies). */
        cache->fp = guard_open_log(path);
        cache->last_check = time(NULL);
        return cache->fp;
    }

    /* Same path: verify rotation at most once per second. */
    time_t now = time(NULL);
    if (now != cache->last_check) {
        cache->last_check = now;
        struct stat st_path, st_fd;
        int fd = fileno(cache->fp);
        if (stat(path, &st_path) == 0 && fstat(fd, &st_fd) == 0 &&
            (st_path.st_dev != st_fd.st_dev ||
             st_path.st_ino != st_fd.st_ino)) {
            /* Rotated with a new file in place: reopen. */
            fclose(cache->fp);
            cache->fp = guard_open_log(path);
        }
    }

    /* Per-write size cap (same semantics as the per-line open, one
     * fstat, no open/close).  The fd is kept: rotation is detected by
     * the 1 s identity check above. */
    if (GUARD_G(max_log_size) > 0) {
        struct stat st_fd;
        int fd = fileno(cache->fp);
        if (fstat(fd, &st_fd) == 0 && S_ISREG(st_fd.st_mode) &&
            st_fd.st_size > (off_t)GUARD_G(max_log_size)) {
            static zend_bool warned = 0;
            if (!warned) {
                warned = 1;
                php_error_docref(NULL, E_WARNING,
                    "guard: log file '%s' size %lld exceeds guard.max_log_size "
                    "(%lld); skipping writes until the file is rotated",
                    path, (long long)st_fd.st_size,
                    (long long)GUARD_G(max_log_size));
            }
            return NULL;
        }
    }

    return cache->fp;
}

static void guard_log_close_caches(void)
{
    for (int i = 0; i < 2; i++) {
        if (guard_log_caches[i].fp) {
            fclose(guard_log_caches[i].fp);
            guard_log_caches[i].fp = NULL;
        }
        free(guard_log_caches[i].path);
        guard_log_caches[i].path = NULL;
        guard_log_caches[i].last_check = 0;
    }
}

/* --------------------------------------------------------------------- */
/* CLI invocation context                                                */
/* --------------------------------------------------------------------- */

static zend_bool guard_is_cli_sapi(void)
{
    const char *name = sapi_module.name;
    return name != NULL &&
           (strcmp(name, "cli") == 0 || strcmp(name, "phpdbg") == 0);
}

/* Effective Unix user of the PHP process, e.g. "alice".
 * If launched via sudo, note the invoking human as well:
 * "root(sudo:alice)".  Uses getpwuid_r() so it is safe under ZTS. */
static zend_string *guard_cli_user(void)
{
    uid_t uid = geteuid();
    struct passwd pwbuf, *pw = NULL;
    char pwstr[4096];

    if (getpwuid_r(uid, &pwbuf, pwstr, sizeof(pwstr), &pw) == 0 &&
        pw != NULL && pw->pw_name && pw->pw_name[0] != '\0') {

        const char *sudo_user = getenv("SUDO_USER");
        if (sudo_user && sudo_user[0] != '\0' &&
            strcmp(sudo_user, pw->pw_name) != 0) {
            char buf[512];
            int n = snprintf(buf, sizeof(buf), "%s(sudo:%s)",
                             pw->pw_name, sudo_user);
            return zend_string_init(buf, n > 0 ? (size_t)n : 0, 0);
        }
        return zend_string_init(pw->pw_name, strlen(pw->pw_name), 0);
    }

    char buf[32];
    int n = snprintf(buf, sizeof(buf), "uid:%lu", (unsigned long)uid);
    return zend_string_init(buf, n > 0 ? (size_t)n : 0, 0);
}

/* Entry-point script for a CLI invocation.
 *   php /var/www/cron/job.php  -> "/var/www/cron/job.php"
 *   php -r '...'               -> "Command line code" (or similar)
 *   php -a                      -> "Standard input code"
 * Returns a zend_string the caller owns, or NULL if nothing is set. */
static zend_string *guard_cli_script(void)
{
    /* Primary: what CLI SAPI is actually executing. */
    if (SG(request_info).path_translated &&
        SG(request_info).path_translated[0] != '\0') {
        const char *s = SG(request_info).path_translated;
        return zend_string_init(s, strlen(s), 0);
    }

    /* Fallback: $_SERVER['SCRIPT_FILENAME'] when _SERVER is materialized. */
    zend_string *sf = get_server_var("SCRIPT_FILENAME");
    if (sf && ZSTR_LEN(sf) > 0) {
        return zend_string_copy(sf);
    }

    /* Last resort: argv[0] (covers shebang wrappers, etc.). */
    if (SG(request_info).argv &&
        SG(request_info).argv[0] &&
        SG(request_info).argv[0][0] != '\0') {
        const char *s = SG(request_info).argv[0];
        return zend_string_init(s, strlen(s), 0);
    }

    return NULL;
}

/* Best-effort parent process name (Linux only).  Useful to distinguish
 * cron / shell / sudo / supervisord / php-fpm-triggered CLI. */
static zend_string *guard_cli_parent(void)
{
#ifdef __linux__
    pid_t ppid = getppid();
    char path[64];
    int pn = snprintf(path, sizeof(path), "/proc/%ld/comm", (long)ppid);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return NULL;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        return NULL;
    }

    char buf[128];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) {
        return NULL;
    }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ')) {
        n--;
    }
    if (n == 0) {
        return NULL;
    }
    return zend_string_init(buf, n, 0);
#else
    return NULL;
#endif
}

/* Append `[cli:user=…,script=…,parent=…]` to a smart_str.
 * No-op when not running under a CLI SAPI.  The caller escapes the
 * resulting string, so `=` `,` `:` `[` `]` pass through untouched. */
static void guard_append_cli_context(smart_str *out)
{
    if (!guard_is_cli_sapi()) {
        return;
    }

    zend_string *user   = guard_cli_user();
    zend_string *script = guard_cli_script();
    zend_string *parent = guard_cli_parent();

    if (!user && !script && !parent) {
        return;
    }

    smart_str_appendl(out, "[cli:", sizeof("[cli:") - 1);

    int first = 1;
    if (user) {
        smart_str_appendl(out, "user=", sizeof("user=") - 1);
        smart_str_append(out, user);
        first = 0;
    }
    if (script) {
        if (!first) smart_str_appendc(out, ',');
        smart_str_appendl(out, "script=", sizeof("script=") - 1);
        smart_str_append(out, script);
        first = 0;
    }
    if (parent) {
        if (!first) smart_str_appendc(out, ',');
        smart_str_appendl(out, "parent=", sizeof("parent=") - 1);
        smart_str_append(out, parent);
    }
    smart_str_appendc(out, ']');

    if (user)   zend_string_release(user);
    if (script) zend_string_release(script);
    if (parent) zend_string_release(parent);
}

/* --------------------------------------------------------------------- */
/* Syslog channel (guard.log_channel = syslog|both)                       */
/*                                                                       */
/* BLOCK events are additionally written to syslog (facility LOG_AUTH,    */
/* ident "php-guard", LOG_PID) — one bounded line.  Lands in             */
/* journald/auth.log where journalctl and existing monitoring infra see  */
/* them, and where the shipped fail2ban filter can match them.           */
/* --------------------------------------------------------------------- */

static void guard_syslog_emit(const char *func_name, const char *args_str,
                              const char *rule_str, const char *reqid,
                              zend_string *ip, zend_string *uri)
{
    static zend_bool opened = 0;

    /* Bounded, newline-free excerpt of the call arguments. */
    char a[257];
    size_t n = 0;
    const char *p = args_str;
    while (*p && n < sizeof(a) - 8) {
        a[n++] = (*p == '\n' || *p == '\r' || *p == '\t') ? ' ' : *p;
        p++;
    }
    if (*p) {
        memcpy(a + n, "...", 4);
        n += 4;
    } else {
        a[n] = '\0';
    }

    if (!opened) {
        opened = 1;
        openlog("php-guard", LOG_PID, LOG_AUTH);
    }

    syslog(LOG_WARNING,
           "BLOCK func=%s rule=%s ip=%s uri=%s reqid=%s args=%.240s",
           (func_name && *func_name) ? func_name : "-",
           (rule_str && *rule_str) ? rule_str : "-",
           (ip && ZSTR_LEN(ip)) ? ZSTR_VAL(ip) : "-",
           (uri && ZSTR_LEN(uri)) ? ZSTR_VAL(uri) : "-",
           (reqid && *reqid) ? reqid : "-",
           a);
}

static void guard_write_log(
    const char *path,
    const char *action,
    const char *rule,
    const char *func_name,
    const char *args_str,
    zend_execute_data *execute_data,
    const char *alt_file,
    uint32_t alt_line
)
{
    const zend_bool do_file =
        GUARD_G(log_channel) != GUARD_LOG_CHANNEL_SYSLOG;
    const zend_bool do_syslog =
        GUARD_G(log_channel) != GUARD_LOG_CHANNEL_FILE &&
        action && strcmp(action, "BLOCK") == 0;

    if (!do_file && !do_syslog) {
        return;                   /* syslog-only channel: non-BLOCK line */
    }
    if (do_file && (!path || !*path)) {
        return;                   /* nothing writable to do */
    }

    const char *action_str = action;
    const char *rule_str   = rule;

    if (GUARD_G(max_log_lines_per_request) > 0) {
        if (GUARD_G(log_lines_this_request) >=
            GUARD_G(max_log_lines_per_request)) {
            if (GUARD_G(log_limit_reached)) {
                return;
            }
            GUARD_G(log_limit_reached) = 1;
            action_str = "TRUNCATED";
            rule_str   = "(log_line_limit)";
        } else {
            GUARD_G(log_lines_this_request)++;
        }
    }

    ensure_server_loaded();

    zend_string *ip   = guard_escape_server_var("REMOTE_ADDR");
    zend_string *host = guard_escape_server_var("HTTP_HOST");
    zend_string *uri  = guard_escape_server_var("REQUEST_URI");
    zend_string *meth = guard_escape_server_var("REQUEST_METHOD");
    zend_string *ua   = guard_escape_server_var("HTTP_USER_AGENT");
    /* Referer — frequently the entry point of the exploit chain (the
     * page that linked to the webshell).  Trailing tab field, so the
     * pipe-field count (and every existing parser) is unchanged. */
    zend_string *ref  = guard_escape_server_var("HTTP_REFERER");

    const char *file = alt_file ? alt_file : "(unknown)";
    uint32_t line    = alt_line;

    /* Walk up to the nearest USER frame so that file/line are valid even
     * when the hooked function is an internal function (shell_exec, exec,
     * system, ...).  Only access op_array.* on ZEND_USER_FUNCTION frames;
     * zend_function is a union and internal_function has different fields
     * at the op_array.filename offset. */
    {
        zend_execute_data *ex = execute_data;
        while (ex) {
            if (ex->func && ex->func->type == ZEND_USER_FUNCTION &&
                ex->func->op_array.filename) {
                file = ZSTR_VAL(ex->func->op_array.filename);
                if (ex->opline) {
                    line = ex->opline->lineno;
                }
                break;
            }
            ex = ex->prev_execute_data;
        }
    }
    zend_string *file_esc = guard_escape(file, strlen(file));
    zend_string *esc      = guard_escape(args_str, strlen(args_str));
    zend_string *rule_esc = guard_escape(rule_str ? rule_str : "",
                                            rule_str ? strlen(rule_str) : 0);

    smart_str bt = {0};
    {
        zend_bool is_block =
            action_str && strcmp(action_str, "BLOCK") == 0;
        zend_bool is_trunc =
            action_str && strcmp(action_str, "TRUNCATED") == 0;

        /* Frame list: on BLOCK when guard.backtrace=1 (historic
         * semantics), and on EVERY logged line when
         * guard.backtrace_log=1 — including LOG and ALLOW, so an
         * operator hunting a webshell in the default mode=log sees the
         * include chain that led to the call. */
        if (!is_trunc &&
            ((GUARD_G(backtrace) && is_block) || GUARD_G(backtrace_log))) {
            guard_format_backtrace(&bt);
        }
        /* For CLI, append `[cli:user=…,script=…,parent=…]` so a console
         * invocation is not just a bare `func@file:line` (or an empty
         * column for LOG/ALLOW). */
        if ((GUARD_G(backtrace) || GUARD_G(backtrace_log)) &&
            guard_is_cli_sapi()) {
            if (bt.s && ZSTR_LEN(bt.s) > 0) {
                smart_str_appendl(&bt, " >> ", 4);
            }
            guard_append_cli_context(&bt);
        }
        smart_str_0(&bt);
        if (bt.s) {
            zend_string *bt_esc = guard_escape(ZSTR_VAL(bt.s), ZSTR_LEN(bt.s));
            zend_string_release(bt.s);
            bt.s = bt_esc;
        }
    }

    /* ISO-8601 UTC with millisecond precision: unambiguous correlation
     * with access logs / journald / the notifier, and bursts inside one
     * second stay orderable across workers (host uniqueness comes from
     * the request_id). */
    struct timespec tsnow;
    clock_gettime(CLOCK_REALTIME, &tsnow);
    struct tm tm_buf;
    gmtime_r(&tsnow.tv_sec, &tm_buf);
    char tb[64];
    snprintf(tb, sizeof(tb), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
             (long)(tsnow.tv_nsec / 1000000));

    /* Hold a reference to request_id for the duration of fprintf so it
     * cannot be released by shutdown paths while the line is being built. */
    zend_string *reqid_z = GUARD_G(request_id);
    if (reqid_z) {
        zend_string_addref(reqid_z);
    }
    const char *reqid = (reqid_z && ZSTR_VAL(reqid_z)) ? ZSTR_VAL(reqid_z) : "-";

    pid_t pid = getpid();

    /* Cache selection: slot 0 for the main log, slot 1 for the
     * allow-log (the policy-switchable path). */
    guard_log_cache *cache =
        (path == GUARD_G(allow_log_file)) ? &guard_log_caches[1]
                                          : &guard_log_caches[0];

    /* Request-variable capture: BLOCK lines only.  Bounded by
     * guard.max_arg_length with an explicit truncation marker;
     * secret-looking keys are redacted before escaping. */
    zend_string *vars_field = NULL;
    if (GUARD_G(log_request_vars) && action_str &&
        strcmp(action_str, "BLOCK") == 0) {
        smart_str v = {0};
        guard_append_request_vars(&v);
        smart_str_0(&v);
        if (v.s && ZSTR_LEN(v.s) > 0) {
            const char *raw = ZSTR_VAL(v.s);
            size_t rawlen = ZSTR_LEN(v.s);
            char *capped = NULL;
            if (guard_args_oversize(rawlen)) {
                capped = guard_cap_args(raw, rawlen);
                if (capped) {
                    raw = capped;
                }
            }
            vars_field = guard_escape(raw, strlen(raw));
            if (capped) {
                free(capped);
            }
        }
        if (v.s) {
            zend_string_release(v.s);
        }
    }

    if (do_file) {
    GUARD_LOG_LOCK();
    FILE *fp = guard_log_get(path, cache);
    if (fp) {
        flock(fileno(fp), LOCK_EX);

        fprintf(fp,
            "[%s] | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s:%u | %s\t%s\t%s\t%s\t%s\n",
            tb,
            (int)pid,
            reqid,
            ip   ? ZSTR_VAL(ip)   : "-",
            host ? ZSTR_VAL(host) : "-",
            uri  ? ZSTR_VAL(uri)  : "-",
            meth ? ZSTR_VAL(meth) : "-",
            ua   ? ZSTR_VAL(ua)   : "-",
            (func_name && *func_name) ? func_name : "-",
            ZSTR_VAL(esc),
            file_esc ? ZSTR_VAL(file_esc) : "-",
            line,
            (action_str && *action_str) ? action_str : "-",
            ZSTR_VAL(rule_esc),
            (bt.s && ZSTR_VAL(bt.s)) ? ZSTR_VAL(bt.s) : "",
            vars_field ? ZSTR_VAL(vars_field) : "",
            ref ? ZSTR_VAL(ref) : ""
        );

        /* The stream is cached across requests: flush inside the lock so
         * the complete line reaches the file while the flock is held
         * (the previous open-per-line code flushed via fclose). */
        fflush(fp);
        flock(fileno(fp), LOCK_UN);
    }
    GUARD_LOG_UNLOCK();
    }

    if (do_syslog) {
        guard_syslog_emit(func_name, args_str, rule_str, reqid, ip, uri);
    }

    zend_string_release(esc);
    zend_string_release(rule_esc);
    if (bt.s) {
        zend_string_release(bt.s);
    }
    if (vars_field) {
        zend_string_release(vars_field);
    }
    if (reqid_z) {
        zend_string_release(reqid_z);
    }

    if (file_esc) {
        zend_string_release(file_esc);
    }
    if (ip)   zend_string_release(ip);
    if (host) zend_string_release(host);
    if (uri)  zend_string_release(uri);
    if (meth) zend_string_release(meth);
    if (ua)   zend_string_release(ua);
    if (ref)  zend_string_release(ref);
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
#define GUARD_HOOK_COUNT         13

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
        capped = guard_cap_args(ZSTR_VAL(args.s), ZSTR_LEN(args.s));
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

        if (guard_include_rules_present) {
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
        capped = guard_cap_args(src, ZSTR_LEN(str));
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
        capped = guard_cap_args(src, ZSTR_LEN(source_string));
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
        capped = guard_cap_args(src, ZSTR_LEN(source_string));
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
    zend_long new_mode;

    if (strcasecmp(v, "block_all") == 0) {
        new_mode = GUARD_MODE_BLOCK_ALL;
    } else if (strcasecmp(v, "block_pattern") == 0) {
        new_mode = GUARD_MODE_BLOCK_PATTERN;
    } else if (strcasecmp(v, "log") == 0) {
        new_mode = GUARD_MODE_LOG;
    } else if (strcasecmp(v, "none") == 0 ||
               strcasecmp(v, "disabled") == 0) {
        new_mode = GUARD_MODE_NONE;
    } else {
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

    /* imap_open() is a known RCE vector (CVE-2018-19518). It is not in
     * the hook table; this warning is the only runtime signal. */
    if (zend_hash_str_exists(&module_registry, "imap", sizeof("imap") - 1)) {
        php_error_docref(NULL, E_WARNING,
            "guard: imap extension is loaded; imap_open() is a known RCE "
            "vector. Ensure that applications validate the "
            "mailbox parameter.");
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

    const char *names[GUARD_HOOK_COUNT] = {
        "exec","system","shell_exec","passthru","proc_open",
        "popen","pcntl_exec","putenv","dl","assert","mail","mb_send_mail",
        "error_log"
    };
    zif_handler hooks[GUARD_HOOK_COUNT] = {
        hook_exec, hook_system, hook_shell_exec, hook_passthru, hook_proc_open,
        hook_popen, hook_pcntl_exec, hook_putenv, hook_dl, hook_assert,
        hook_mail, hook_mb_send_mail, hook_error_log
    };
    for (int i = 0; i < GUARD_HOOK_COUNT; i++) {
        /* mail() is core and always present.  mb_send_mail() may not be
         * registered yet when the mbstring module is loaded after guard:
         * the RINIT below retries the hook until it succeeds. */
        guard_hook_function(names[i], hooks[i], i);
    }

    orig_compile_string = zend_compile_string;
    zend_compile_string = guard_compile_string;

    orig_compile_file = zend_compile_file;
    zend_compile_file = guard_compile_file;
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(guard)
{
    const char *names[GUARD_HOOK_COUNT] = {
        "exec","system","shell_exec","passthru","proc_open",
        "popen","pcntl_exec","putenv","dl","assert","mail","mb_send_mail",
        "error_log"
    };
    for (int i = 0; i < GUARD_HOOK_COUNT; i++) {
        zend_function *func = zend_hash_str_find_ptr(
            CG(function_table), names[i], strlen(names[i]));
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

    /* mb_send_mail() is registered by the mbstring module, which may be
     * loaded after guard.  Retry the hook on every request until the
     * function exists; orig_handlers[GUARD_HOOK_MB_SEND_MAIL] doubles as
     * the "already hooked" flag. */
    if (!orig_handlers[GUARD_HOOK_MB_SEND_MAIL]) {
        GUARD_LOCK();
        if (!orig_handlers[GUARD_HOOK_MB_SEND_MAIL]) {
            guard_hook_function("mb_send_mail", hook_mb_send_mail,
                                GUARD_HOOK_MB_SEND_MAIL);
        }
        GUARD_UNLOCK();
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
