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

#define GUARD_VERSION "0.0.1-alpha"

#define GUARD_MODE_NONE          0   /* extension effectively disabled */
#define GUARD_MODE_DISABLED      GUARD_MODE_NONE
#define GUARD_MODE_LOG           1
#define GUARD_MODE_BLOCK_ALL     2
#define GUARD_MODE_BLOCK_PATTERN 3
#define GUARD_MODE_INHERIT      (-1) /* policy does not override */

#define GUARD_EMPTY_RULES_ALLOW 0
#define GUARD_EMPTY_RULES_BLOCK 1
#define GUARD_EMPTY_RULES_LOG   2

/* Stringify PHP_MAJOR_VERSION / PHP_MINOR_VERSION into "8.1" form */
#define GUARD_STR_HELPER(x) #x
#define GUARD_STR(x)        GUARD_STR_HELPER(x)
#define GUARD_PHP_MM        GUARD_STR(PHP_MAJOR_VERSION) "." GUARD_STR(PHP_MINOR_VERSION)

#define GUARD_DEFAULT_RULES_FILE "/etc/php-guard/" GUARD_PHP_MM "/rules.conf"
#define GUARD_DEFAULT_POLICY_DIR "/etc/php-guard/" GUARD_PHP_MM "/policy.d"
#define GUARD_DEFAULT_LOG_FILE   "/var/log/php-" GUARD_PHP_MM "-guard.log"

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

/* Load-time flags: which context fields the loaded rules/whitelist
 * actually need.  Conditions with match_all=1 never force extraction. */
static int guard_need_headers = 0;   /* any header / user_agent condition */
static int guard_need_bt_file = 0;   /* any backtrace_file condition      */

#define GUARD_MAX_RULE_TOKENS 16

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
    zend_long    empty_rules_action;
    zend_bool    allow_runtime_reload;
    zend_long    max_log_lines_per_request;
    zend_long    max_log_size;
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
    guard_globals->whitelist_file = "";
    guard_globals->mode           = GUARD_MODE_LOG;
    guard_globals->backtrace      = 0;
    guard_globals->policy_owner   = "root";
    guard_globals->policy_group   = "root";
    guard_globals->allow_runtime_reload = 0;
    guard_globals->max_log_lines_per_request = 1000;
    guard_globals->max_log_size = 104857600;   /* 100 MB */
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
    STD_PHP_INI_ENTRY("guard.whitelist_file", "",
                      PHP_INI_SYSTEM, OnUpdateString,
                      whitelist_file, zend_guard_globals, guard_globals)
    PHP_INI_ENTRY("guard.mode", "log", PHP_INI_SYSTEM, OnUpdateMode)
    STD_PHP_INI_ENTRY("guard.backtrace", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      backtrace, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.allow_runtime_reload", "0",
                      PHP_INI_SYSTEM, OnUpdateBool,
                      allow_runtime_reload, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.max_log_lines_per_request", "1000",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      max_log_lines_per_request, zend_guard_globals, guard_globals)
    STD_PHP_INI_ENTRY("guard.max_log_size", "104857600",
                      PHP_INI_SYSTEM, OnUpdateLong,
                      max_log_size, zend_guard_globals, guard_globals)
PHP_INI_END()

static int guard_random_bytes(void *buf, size_t len)
{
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

static void guard_generate_request_id(void)
{
    unsigned char rnd[16];
    char hex[33];

    if (guard_random_bytes(rnd, sizeof(rnd)) == 0) {
        static const char h[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(rnd); i++) {
            hex[i * 2]     = h[rnd[i] >> 4];
            hex[i * 2 + 1] = h[rnd[i] & 0x0f];
        }
        hex[32] = '\0';
    } else {
        snprintf(hex, sizeof(hex), "%08x%08x%08x%08x",
                 (unsigned)getpid(),
                 (unsigned)time(NULL),
                 (unsigned)clock(),
                 (unsigned)rand());
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    unsigned long long ns =
        (unsigned long long)ts.tv_sec * 1000000000ULL +
        (unsigned long long)ts.tv_nsec;
    unsigned long long cnt = atomic_fetch_add(&guard_request_counter, 1);

    char buf[128];
    int n = snprintf(buf, sizeof(buf), "%s-%d-%llu-%llu",
                     hex, (int)getpid(), ns, cnt);

    if (GUARD_G(request_id)) {
        zend_string_release(GUARD_G(request_id));
    }
    GUARD_G(request_id) = zend_string_init(buf, n > 0 ? (size_t)n : 0, 0);
}

static zend_string *get_server_var(const char *key)
{
    zval *server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) return NULL;
    zval *val = zend_hash_str_find(Z_ARRVAL_P(server), key, strlen(key));
    if (!val || Z_TYPE_P(val) != IS_STRING) return NULL;
    return Z_STR_P(val);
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
                guard_need_headers = 1;
            }
            if (c->kind == GUARD_FIELD_BT_FILE) {
                guard_need_bt_file = 1;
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
                guard_need_headers = 1;
            }
            if (c->kind == GUARD_FIELD_BT_FILE) {
                guard_need_bt_file = 1;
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
static void guard_header_display_name(const char *raw, size_t rawlen,
                                      char *out, size_t outsz)
{
    size_t o = 0;
    size_t i;
    int start = 1;

    for (i = 0; i < rawlen && o + 1 < outsz; i++) {
        char ch = (raw[i] == '_') ? '-' : raw[i];
        if (ch == '-') {
            start = 1;
        } else if (start) {
            ch = (char)toupper((unsigned char)ch);
            start = 0;
        } else {
            ch = (char)tolower((unsigned char)ch);
        }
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
        smart_str_appendl(&blob, ZSTR_VAL(Z_STR_P(v)),
                          ZSTR_LEN(Z_STR_P(v)));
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

    if (guard_need_headers) {
        /* _SERVER may not be materialized yet (first hook of a request);
         * force the auto-global binding before reading it. */
        ensure_server_loaded();
        zend_string *ua = get_server_var("HTTP_USER_AGENT");
        ctx->user_agent = ua ? ZSTR_VAL(ua) : NULL;
    }
    if (guard_need_bt_file) {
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

static void guard_build_hash(void)
{
    if (rules_count < GUARD_HASH_THRESHOLD) return;

    for (int i = 0; i < rules_count; i++) {
        if (strcmp(rules[i].function_name, "*") == 0) {
            /* wildcard rules require linear scan */
            return;
        }
    }

    zend_hash_init(&by_func_hash, rules_count * 2, NULL, NULL, 0);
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

static int guard_check_block(const char *func_name, const char *args_str,
                                const char **matched_rule,
                                guard_match_ctx *ctx)
{
    if (matched_rule) *matched_rule = "";
    zend_long mode = GUARD_G(mode);

    /* none / disabled — completely skip all checking and logging decisions */
    if (mode == GUARD_MODE_NONE) return 0;

    if (mode == GUARD_MODE_LOG) return 0;
    if (mode == GUARD_MODE_BLOCK_ALL) {
        GUARD_LOCK();
        int wl = guard_whitelist_allows(func_name, args_str, ctx);
        GUARD_UNLOCK();
        if (wl) {
            if (matched_rule) *matched_rule = "(whitelist)";
            return 0;
        }
        if (matched_rule) *matched_rule = "(block_all)";
        return 1;
    }

    GUARD_LOCK();

    if (rules_count == 0) {
        switch (GUARD_G(empty_rules_action)) {
            case GUARD_EMPTY_RULES_BLOCK:
                if (matched_rule) *matched_rule = "(no_rules)";
                GUARD_UNLOCK();
                return 1;
            case GUARD_EMPTY_RULES_LOG:
                if (matched_rule) *matched_rule = "(no_rules)";
                GUARD_UNLOCK();
                return 0;
            case GUARD_EMPTY_RULES_ALLOW:
            default:
                if (matched_rule) *matched_rule = "";
                GUARD_UNLOCK();
                return 0;
        }
    }

    if (guard_whitelist_allows(func_name, args_str, ctx)) {
        if (matched_rule) *matched_rule = "(whitelist)";
        GUARD_UNLOCK();
        return 0;
    }

    int blocked = 0;
    if (by_func_hash_valid) {
        rule_indices *ri = zend_hash_str_find_ptr(&by_func_hash,
                                                  func_name, strlen(func_name));
        if (ri) {
            for (int i = 0; i < ri->count; i++) {
                int idx = ri->indices[i];
                if (idx < 0 || idx >= rules_count) continue;
                guard_rule *r = &rules[idx];
                if (guard_rule_matches(r, args_str, ctx)) {
                    if (matched_rule) *matched_rule = r->pattern;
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
                if (matched_rule) *matched_rule = rules[i].pattern;
                blocked = 1;
                break;
            }
        }
    }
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
    if (!path || !*path) {
        return;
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
    if (GUARD_G(backtrace) && action_str && strcmp(action_str, "BLOCK") == 0) {
        guard_format_backtrace(&bt);
        smart_str_0(&bt);
        if (bt.s) {
            zend_string *bt_esc = guard_escape(ZSTR_VAL(bt.s), ZSTR_LEN(bt.s));
            zend_string_release(bt.s);
            bt.s = bt_esc;
        }
    }

    time_t now = time(NULL);
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);
    char tb[64];
    strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M:%S", &tm_buf);

    /* Hold a reference to request_id for the duration of fprintf so it
     * cannot be released by shutdown paths while the line is being built. */
    zend_string *reqid_z = GUARD_G(request_id);
    if (reqid_z) {
        zend_string_addref(reqid_z);
    }
    const char *reqid = (reqid_z && ZSTR_VAL(reqid_z)) ? ZSTR_VAL(reqid_z) : "-";

    pid_t pid = getpid();
    FILE *fp = guard_open_log(path);
    if (fp) {
        GUARD_LOG_LOCK();
        flock(fileno(fp), LOCK_EX);

        fprintf(fp,
            "[%s] | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s:%u | %s\t%s\t%s\n",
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
            (bt.s && ZSTR_VAL(bt.s)) ? ZSTR_VAL(bt.s) : ""
        );

        flock(fileno(fp), LOCK_UN);
        GUARD_LOG_UNLOCK();
        fclose(fp);
    }

    zend_string_release(esc);
    zend_string_release(rule_esc);
    if (bt.s) {
        zend_string_release(bt.s);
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
}

static const char *guard_action_for(int block)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) return "NONE";
    if (block) return "BLOCK";
    if (GUARD_G(mode) == GUARD_MODE_LOG) return "LOG";
    return "ALLOW";
}

typedef void (*zif_handler)(INTERNAL_FUNCTION_PARAMETERS);
static zif_handler  orig_handlers[10];
static const char  *hooked_names[10];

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

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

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

static void guard_hook_generic(
    INTERNAL_FUNCTION_PARAMETERS,
    const char *func_name,
    zif_handler orig_handler
)
{
    if (GUARD_G(mode) == GUARD_MODE_DISABLED ||
        GUARD_G(mode) == GUARD_MODE_NONE) {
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
                smart_str_appendl(&args, "<array>", 7);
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

    /* One call context per hook invocation: shared by the raw-args and
     * shell-normalized checks so headers/backtrace are built once. */
    guard_match_ctx ctx;
    guard_ctx_init(&ctx, execute_data, NULL);

    const char *rule = "";
    int block = guard_check_block(func_name, args_str, &rule, &ctx);

    if (!block && args.s && guard_is_shell_func(func_name)) {
        smart_str norm = {0};
        guard_append_shell_normalized(&norm, args_str, strlen(args_str));
        smart_str_0(&norm);

        if (norm.s && ZSTR_LEN(norm.s) > 0) {
            const char *rule2 = "";
            block = guard_check_block(func_name, ZSTR_VAL(norm.s), &rule2, &ctx);
            if (block) {
                rule = rule2;
            }
        }
        if (norm.s) {
            zend_string_release(norm.s);
        }
    }

    if (GUARD_G(mode) == GUARD_MODE_LOG) {
        block = 0;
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

    if (block) {
        zend_throw_error(NULL,
            "guard: %s() blocked by rule '%s'",
            func_name, (rule && *rule) ? rule : "(block)");
        RETURN_THROWS();
    }

    orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

#define DEFINE_HOOK(name, idx) \
    static void hook_##name(INTERNAL_FUNCTION_PARAMETERS) { \
        guard_hook_generic(INTERNAL_FUNCTION_PARAM_PASSTHRU, \
                              #name, orig_handlers[idx]); \
    }

DEFINE_HOOK(exec,        0)
DEFINE_HOOK(system,      1)
DEFINE_HOOK(shell_exec,  2)
DEFINE_HOOK(passthru,    3)
DEFINE_HOOK(proc_open,   4)
DEFINE_HOOK(popen,       5)
DEFINE_HOOK(pcntl_exec,  6)
DEFINE_HOOK(putenv,      7)
DEFINE_HOOK(dl,          8)
DEFINE_HOOK(assert,      9)

#if PHP_VERSION_ID < 80000
static zend_op_array *guard_compile_string(zval *source_string, char *filename)
{
    if (GUARD_G(mode) == GUARD_MODE_NONE) {
        return orig_compile_string(source_string, filename);
    }

    zend_string *str = zval_get_string(source_string);
    const char  *src = str ? ZSTR_VAL(str) : "";
    const char  *fname = filename ? filename : "(eval)";

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    const char *rule = "";
    int block = guard_check_block("eval", src, &rule, &ctx);
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }
    if (str) zend_string_release(str);

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        return NULL;
    }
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

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    const char *rule = "";
    int block = guard_check_block("eval", src, &rule, &ctx);
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        return NULL;
    }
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

    guard_match_ctx ctx;
    guard_ctx_init(&ctx, NULL, fname);

    const char *rule = "";
    int block = guard_check_block("eval", src, &rule, &ctx);
    const char *action = guard_action_for(block);

    guard_write_log(GUARD_G(log_file), action, rule,
                       "eval", src, NULL, fname, 0);

    if (!block && GUARD_G(mode) != GUARD_MODE_LOG &&
        GUARD_G(allow_log_file) && *GUARD_G(allow_log_file)) {
        guard_write_log(GUARD_G(allow_log_file), "ALLOW", rule,
                           "eval", src, NULL, fname, 0);
    }

    if (block) {
        zend_throw_error(NULL,
            "Security policy: eval() is blocked by guard");
        return NULL;
    }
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
    guard_check_uncovered_sinks();
    guard_load_rules();
    guard_load_dir_policies(GUARD_G(policy_dir));

    const char *names[10] = {
        "exec","system","shell_exec","passthru","proc_open",
        "popen","pcntl_exec","putenv","dl","assert"
    };
    zif_handler hooks[10] = {
        hook_exec, hook_system, hook_shell_exec, hook_passthru, hook_proc_open,
        hook_popen, hook_pcntl_exec, hook_putenv, hook_dl, hook_assert
    };
    for (int i = 0; i < 10; i++) {
        zend_function *func = zend_hash_str_find_ptr(
            CG(function_table), names[i], strlen(names[i]));
        if (func && func->type == ZEND_INTERNAL_FUNCTION) {
            orig_handlers[i] = func->internal_function.handler;
            hooked_names[i]  = names[i];
            func->internal_function.handler = hooks[i];
        }
    }

    orig_compile_string = zend_compile_string;
    zend_compile_string = guard_compile_string;
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(guard)
{
    const char *names[10] = {
        "exec","system","shell_exec","passthru","proc_open",
        "popen","pcntl_exec","putenv","dl","assert"
    };
    for (int i = 0; i < 10; i++) {
        zend_function *func = zend_hash_str_find_ptr(
            CG(function_table), names[i], strlen(names[i]));
        if (func && func->type == ZEND_INTERNAL_FUNCTION && orig_handlers[i])
            func->internal_function.handler = orig_handlers[i];
    }
    if (orig_compile_string) zend_compile_string = orig_compile_string;
    guard_free_rules();
    guard_free_dir_policies();
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_RINIT_FUNCTION(guard)
{
#if defined(ZTS) && PHP_VERSION_ID < 80000
    ZEND_TSRMLS_CACHE_UPDATE();
#endif

    guard_apply_dir_policy();

    GUARD_G(log_lines_this_request) = 0;
    GUARD_G(log_limit_reached) = 0;

    /* Reset the per-request header cache for field conditions. */
    GUARD_G(hdr_built) = 0;
    GUARD_G(hdr_blob)  = NULL;
    GUARD_G(hdr_map)   = NULL;

    guard_generate_request_id();

    /* Auto-reload when rules or whitelist file mtime changes */
    static time_t last_rules_mtime = 0;
    static time_t last_whitelist_mtime = 0;
    struct stat st;
    int need_reload = 0;

    const char *rules_path = GUARD_G(rules_file);
    if (rules_path && *rules_path && stat(rules_path, &st) == 0) {
        if (st.st_mtime != last_rules_mtime) {
            need_reload = 1;
            last_rules_mtime = st.st_mtime;
        }
    }

    const char *wl_path = GUARD_G(whitelist_file);
    if (wl_path && *wl_path && stat(wl_path, &st) == 0) {
        if (st.st_mtime != last_whitelist_mtime) {
            need_reload = 1;
            last_whitelist_mtime = st.st_mtime;
        }
    }

    if (need_reload) {
        guard_load_rules();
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
