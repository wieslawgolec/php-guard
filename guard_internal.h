/* guard_internal.h — shared types, module globals and cross-file
 * declarations for the php-guard sources.
 *
 * Layout after the split (review item: split the ~4k-line guard.c):
 *   guard.c         module entry, INI table, hooks, guard_check_block(),
 *                   request-id generation
 *   guard_log.c     escaping, cached log-file writer, syslog channel,
 *                   request-variable and CLI context
 *   guard_policy.c  hardened file opens (O_NOFOLLOW + owner/mode checks),
 *                   INI parsing, per-directory policy table
 *   guard_rules.c   rule grammar, loading, indexing and matching
 *
 * Every translation unit includes only this header.  guard.c stays the
 * only file that declares (ZEND_DECLARE_MODULE_GLOBALS) the module
 * globals; all other files access them through GUARD_G() below.
 */
#ifndef GUARD_INTERNAL_H
#define GUARD_INTERNAL_H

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
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <regex.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <stdint.h>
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

/* Operating modes (guard.mode). */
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

#define GUARD_LOG_FORMAT_TEXT 0   /* guard.log_format=text (default): the
                                   * historic pipe/tab line format     */
#define GUARD_LOG_FORMAT_JSON 1   /* guard.log_format=json: one JSON
                                   * object per line (SIEM ingestion)  */

/* PCRE2 rule engine.  When libpcre2-8 was found at configure time
 * (HAVE_GUARD_PCRE2, --enable-guard-pcre2, default auto-detect) rules
 * compile through pcre2_compile() + pcre2_jit_compile() instead of POSIX
 * regcomp()/regexec().  PHP 7.3+ already loads libpcre2-8 into the
 * process, so a distro PHP build reuses the resident copy: no extra
 * library pages, and the JIT matcher is considerably faster than
 * glibc's regexec().  Without the header/library, or with
 * --disable-guard-pcre2, the code compiles the untouched POSIX path —
 * same grammar, same behaviour.  All guard_rule_matches() callers hold
 * GUARD_LOCK() and the engine is single-threaded on NTS builds, so the
 * per-rule pcre2_match_data can be shared. */
/* Rule engine / policy files: PCRE2 when built with libpcre2-8, and zlib
 * for inflating gzip/zlib payloads during shell normalization
 * (--enable-guard-zlib, default auto-detect).  Without zlib the decode
 * pass simply has no inflate step; everything else is identical. */
#ifdef HAVE_GUARD_PCRE2
# define PCRE2_CODE_UNIT_WIDTH 8
# include <pcre2.h>
#endif
#ifdef HAVE_GUARD_ZLIB
# include <zlib.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* ZTS-only mutex protecting the shared rule/whitelist data.
 * Defined in guard_rules.c; a no-op on non-ZTS builds. */
#ifdef ZTS
extern pthread_mutex_t guard_mutex;
#define GUARD_LOCK()   pthread_mutex_lock(&guard_mutex)
#define GUARD_UNLOCK() pthread_mutex_unlock(&guard_mutex)
#else
#define GUARD_LOCK()
#define GUARD_UNLOCK()
#endif

/* Always-available mutex serializing log writes within a process (safe on
 * all PHP 7.0–8.7 builds).  Defined in guard_log.c. */
extern pthread_mutex_t guard_log_mutex;
#define GUARD_LOG_LOCK()   pthread_mutex_lock(&guard_log_mutex)
#define GUARD_LOG_UNLOCK() pthread_mutex_unlock(&guard_log_mutex)

/* PHP < 8.0 ZTS: every translation unit needs the declaration of the
 * TSRMLS cache that guard.c defines (shared builds get it from TSRM.h,
 * static-cache builds do not — declare it here unconditionally, a
 * duplicate extern is harmless). */
#if defined(ZTS) && PHP_VERSION_ID < 80000
ZEND_TSRMLS_CACHE_EXTERN()
#endif

/* Round-trip-safe double rendering for smart_str (PHP < 8.1 shim). */
#if PHP_VERSION_ID < 80100
static inline void guard_append_double(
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

/* Extra matchable fields for rules / whitelist entries. */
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
#ifdef HAVE_GUARD_PCRE2
    pcre2_code       *pcre2_code;   /* compiled pattern (JIT when the host
                                     * supports it); NULL on POSIX builds */
    pcre2_match_data *pcre2_match;  /* 1-ovector match data, shared under
                                     * GUARD_LOCK (see the comment above) */
#endif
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

/* Call context for field matching.  The expensive parts (headers) are
 * cached per request; file comes from the same nearest-user-frame walk
 * the logger uses; backtrace_file from the nearest backtrace frame.
 * Built by guard_ctx_init() in guard_rules.c for every hooked call. */
typedef struct {
    const char *file;            /* executed file, "(unknown)" fallback */
    const char *user_agent;      /* raw User-Agent or NULL */
    const char *backtrace_file;  /* nearest backtrace frame file or NULL */
    char        bt_file_buf[4096];
} guard_match_ctx;

/* Shared rule/whitelist state.  Defined in guard_rules.c; mutation
 * happens under GUARD_LOCK and readers that need a consistent view hold
 * it too. */
extern guard_rule *rules;
extern int rules_count;
extern int rules_cap;
extern guard_rule *whitelist;
extern int whitelist_count;
extern int whitelist_cap;

/* Set when any loaded rule's function name is exactly "include" (used by
 * the log-only include/require visibility hook; recomputed on every rule
 * load). */
extern atomic_int guard_include_rules_present;

/* Which context fields the loaded rules/whitelist actually need
 * (atomic: written on rule reload, read unlocked in the hook paths). */
extern atomic_int guard_need_headers;
extern atomic_int guard_need_bt_file;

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
    zend_bool    redact_putenv;    /* redact secret putenv() values         */
    zend_long    log_channel;      /* file / syslog / both                  */
    zend_long    log_format;       /* GUARD_LOG_FORMAT_TEXT / _JSON         */
    char        *include_filter;   /* raw guard.include_filter spec (parsed
                                     * into the process-wide table in
                                     * guard.c at MINIT)                    */
    char        *test_rule;        /* guard.test_rule: run the offline rule
                                     * tester at CLI startup and stop       */
    char        *test_rule_file;   /* guard.test_rule_file: file context for
                                     * the tester (file= rule conditions)   */
    char        *incoming_request_id_header;
                                   /* guard.incoming_request_id_header: HTTP
                                     * header that carries a proxy/APM request
                                     * id ("X-Request-ID"); "" = generate    */
    zend_bool    log_buffer;       /* buffer LOG lines, flush at request end */
    zend_long    log_buffer_size;  /* flush cap for the LOG buffer (bytes)  */
    smart_str    log_buf;          /* request-scoped LOG line buffer (owned;
                                     * flushed by guard_flush_log_buffer()) */
    zend_long    log_lines_this_request;
    zend_bool    log_limit_reached;
    zend_string *request_id;
    zend_long    reload_interval;  /* guard.reload_interval (seconds): the
                                     * rules/whitelist mtime check and the
                                     * policy realpath run at most this often
                                     * per worker; 0 = every request        */

    /* Per-request HTTP header cache for field conditions (built lazily
     * on the first header/user_agent condition evaluation, freed in
     * RSHUTDOWN).  hdr_blob is the serialized "Name: value\n" blob used
     * by bare header=... conditions; hdr_map maps lowercase header names
     * to their values for header.<Name>=... lookups. */
    zend_bool    hdr_built;
    zend_string *hdr_blob;
    HashTable   *hdr_map;
ZEND_END_MODULE_GLOBALS(guard)

/* Defined in guard.c (the only translation unit that sees
 * ZEND_DECLARE_MODULE_GLOBALS). */
ZEND_EXTERN_MODULE_GLOBALS(guard)
#define GUARD_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(guard, v)

/* Parse a guard.mode string ("log", "block_all", "block_pattern", "none",
 * "disabled"); returns GUARD_MODE_* or -1 when unrecognized.  Used by the
 * INI handler in guard.c and by the directory-policy parser in
 * guard_policy.c so both accept the same vocabulary. */
zend_long guard_mode_from_string(const char *v);

/* Lazily build GUARD_G(request_id) on the first logged event (declared in
 * guard.c).  Clean requests that never trigger a hooked function never pay
 * for the id: no getrandom() call, no clock_gettime(), no formatting.
 * When guard.incoming_request_id_header is configured and the header is
 * present and safe, its value becomes the request_id verbatim. */
void guard_ensure_request_id(void);

/* Write out the request-scoped LOG line buffer (declared in guard_log.c).
 * Called by the log writer before every synchronous (non-buffered) line so
 * the file keeps chronological order, when the buffer cap is reached, and
 * once in RINIT/RSHUTDOWN.  BLOCK / ALLOW / TRUNCATED lines are never
 * buffered. */
void guard_flush_log_buffer(void);

#include "guard_log.h"
#include "guard_policy.h"
#include "guard_rules.h"

#endif /* GUARD_INTERNAL_H */
