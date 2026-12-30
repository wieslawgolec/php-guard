#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "guard_internal.h"

/* guard_log.c — log channel of php-guard: escaping, the cached log-file
 * writer (file + syslog), request-variable capture and CLI context.
 * Prototypes in guard_log.h; shared declarations in guard_internal.h. */

/* Always-available mutex serializing log writes within a process
 * (declared in guard_internal.h). */
pthread_mutex_t guard_log_mutex = PTHREAD_MUTEX_INITIALIZER;

zend_string *get_server_var(const char *key)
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

zend_string *guard_escape(const char *s, size_t len)
{
    smart_str out = {0};
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '\n': smart_str_appendl(&out, "\\n", 2); break;
            case '\r': smart_str_appendl(&out, "\\r", 2); break;
            case '\t': smart_str_appendl(&out, "\\t", 2); break;
            case '\\': smart_str_appendl(&out, "\\\\", 2); break;
            case '|':  smart_str_appendl(&out, "\\|", 2); break;
            case '\0': smart_str_appendl(&out, "\\0", 2); break;
            case '<':  smart_str_appendl(&out, "\\x3c", 4); break;
            case '>':  smart_str_appendl(&out, "\\x3e", 4); break;
            case '?':  smart_str_appendl(&out, "\\x3f", 4); break;
            default:
                if (c < 0x20 || c == 0x7f) {
                    /* Remaining C0 controls (\x01-\x08, \x0b, \x0c,
                     * \x0e-\x1f) and DEL.  ESC (\x1b) in particular is a
                     * terminal-injection vector for `tail -f`/`less` and
                     * for journalctl.  c is unsigned, so 0x80-0xff bytes
                     * (non-UTF-8 payload) still pass through verbatim. */
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\x%02x", (unsigned)c);
                    smart_str_appendl(&out, buf, 4);
                } else {
                    smart_str_appendc(&out, (char)c);
                }
                break;
        }
    }
    smart_str_0(&out);
    return out.s ? out.s : ZSTR_EMPTY_ALLOC();
}

zend_string *guard_escape_server_var(const char *key)
{
    zend_string *v = get_server_var(key);
    if (!v) {
        return NULL;
    }
    return guard_escape(ZSTR_VAL(v), ZSTR_LEN(v));
}

/* returns non-zero when a captured argument string exceeds
 * guard.max_arg_length. */
zend_bool guard_args_oversize(size_t len)
{
    zend_long cap = GUARD_G(max_arg_length);
    return cap > 0 && len > (size_t)cap;
}

/* bounded copy for argument strings that exceed
 * guard.max_arg_length.  The copy is capped and ends with an explicit
 * marker so operators can tell a truncated capture from a complete one.
 * Returns a malloc'd NUL-terminated string, or NULL when the input is
 * within the cap or on allocation failure (callers then keep the
 * original string but still treat the call as oversize — fail closed).
 * The copied bytes may contain embedded NULs (PHP strings preserve
 * them), so when out_len is non-NULL it receives the exact length of the
 * returned buffer on success — callers must use it instead of strlen(),
 * which would silently truncate at the first embedded NUL.  *out_len is
 * left untouched on failure. */
char *guard_cap_args(const char *s, size_t len, size_t *out_len)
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
    if (out_len) {
        *out_len = keep + sizeof(marker) - 1;
    }
    return out;
}

void guard_format_backtrace(smart_str *out)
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

void ensure_server_loaded(void)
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

void guard_log_close_caches(void)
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
    /* openlog() one-shot flag.  Atomic (not a plain zend_bool): under
     * ZTS the first concurrent BLOCK events race here; openlog() is
     * idempotent, but the flag should still follow the same
     * atomic treatment as every other cross-thread static. */
    static atomic_int opened = 0;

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

    if (atomic_exchange(&opened, 1) == 0) {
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

void guard_write_log(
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
                capped = guard_cap_args(raw, rawlen, &rawlen);
                if (capped) {
                    raw = capped;
                }
            }
            /* Pass the exact length: the captured smart_str (and the
             * capped copy) may contain embedded NULs from PHP string
             * values — strlen() would silently drop everything after
             * the first one.  Embedded NULs are escaped as \0 by
             * guard_escape(). */
            vars_field = guard_escape(raw, rawlen);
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