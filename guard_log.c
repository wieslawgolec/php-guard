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

/* Redaction helpers (defined further down; used by guard_write_log
 * before their definitions). */
static zend_bool guard_key_is_secret(const char *key, size_t len);
static char *guard_secret_shape(const char *v, size_t len);
static char *guard_redact_putenv_arg(const char *s, size_t len);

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

/* Redact a stringified putenv() argument ("NAME=VALUE"): when the name
 * is secret-looking, replace the value with its ERE shape.  Returns a
 * malloc'd replacement, or NULL when the argument is not secret (the
 * caller keeps the original).  Env names are matched with the same
 * lowercased substring test as request keys — case-insensitive on
 * purpose, so "Secret_Token=x" is redacted too (fail-safe). */
static char *guard_redact_putenv_arg(const char *s, size_t len)
{
    const char *eq;
    size_t name_len;
    char *shape;
    char *out;
    size_t o = 0;

    if (!GUARD_G(redact_putenv)) {
        return NULL;
    }
    eq = memchr(s, '=', len);
    if (!eq || eq == s) {
        return NULL;             /* no "NAME=" part: nothing to redact */
    }
    name_len = (size_t)(eq - s);
    if (!guard_key_is_secret(s, name_len)) {
        return NULL;
    }

    shape = guard_secret_shape(eq + 1, len - name_len - 1);
    if (!shape) {
        return NULL;
    }
    out = malloc(name_len + 1 + strlen(shape) + 1);
    if (!out) {
        free(shape);
        return NULL;
    }
    memcpy(out, s, name_len);
    o = name_len;
    out[o++] = '=';
    memcpy(out + o, shape, strlen(shape));
    o += strlen(shape);
    out[o] = '\0';
    free(shape);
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
 * secret-looking word after lowercasing) is treated as secret.  Words
 * match as substrings on purpose (fail-safe: "apikey", "auth_token",
 * "secret_key" all hit).  "key" is deliberately broad — a key named
 * "monkey" gets redacted too, which is acceptable for a fail-safe
 * redactor. */
static zend_bool guard_key_is_secret(const char *key, size_t len)
{
    static const char *words[] = {
        "password", "passwd", "pwd", "pass", "secret", "token",
        "apikey", "api_key", "auth", "authorization", "credential",
        "private", "session", "sessid", "csrf", "key", "jwt",
        "preload", NULL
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

/* Build a POSIX ERE fragment describing a redacted value so whitelist
 * rules can be authored straight from the log line: the shape is meant
 * to be pasted into rules.conf / whitelist.conf as-is.  Examples:
 *   "1234"          -> [0-9]{4}
 *   "d41d8cd9..."   -> [0-9a-f]{32}
 *   "aBc-123_xyz"   -> [A-Za-z0-9_-]{11}
 *   eyXX.eyYY.zz    -> [A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+
 *   "p@ssw0rd!"     -> [A-Za-z0-9@!]{8}
 * Long captures use an open-ended interval ({4096,}) because the value
 * may be truncated by guard.max_arg_length.  The fragment never
 * contains backslashes, spaces or commas (backslashes would be escaped
 * by guard_escape(), spaces/commas would break the ", "-separated
 * vars-field format), and '.' is emitted unescaped (it matches any
 * character — slightly looser than the truth).  Returns a malloc'd
 * string or NULL on allocation failure. */
static char *guard_secret_shape(const char *v, size_t len)
{
    char buf[160];
    char ccl[64];
    size_t o = 0;
    size_t i;
    zend_bool has_upper = 0, has_lower = 0, has_digit = 0;
    zend_bool hex_lower = 1, hex_mixed = 1, alnum_only = 1, b64url = 1;
    zend_bool printable = 1, has_space = 0, hazard = 0;
    zend_bool has_dash = 0, has_underscore = 0, has_dot = 0;
    int dots = 0, specials = 0;
    char sp[8];
    size_t spn = 0;
    size_t shown = len > 4096 ? 4096 : len;
    const char *rep = (len > 4096) ? "," : "";

    if (len == 0) {
        return strdup("(redacted:empty)");
    }
    for (i = 0; i < shown; i++) {
        unsigned char c = (unsigned char)v[i];
        if (c >= 'A' && c <= 'Z') {
            has_upper = 1;
        } else if (c >= 'a' && c <= 'z') {
            has_lower = 1;
        } else if (c >= '0' && c <= '9') {
            has_digit = 1;
        } else if (c == ' ' || (c >= 0x09 && c <= 0x0d)) {
            has_space = 1;
        }
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            hex_lower = 0;
        }
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            hex_mixed = 0;
        }
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z'))) {
            alnum_only = 0;
        }
        if (c != '.' && !((c >= '0' && c <= '9') ||
                          (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') || c == '-' ||
                          c == '_' || c == '+' || c == '/' ||
                          c == '=')) {
            b64url = 0;      /* dots are allowed (JWT segments) */
        }
        if (c < 0x20 || c == 0x7f || c >= 0x80) {
            printable = 0;
        }
        if (c == '-') {
            has_dash = 1;
        }
        if (c == '_') {
            has_underscore = 1;
        }
        if (c == '.') {
            has_dot = 1;
            dots++;
        }
        if (c != '-' && c != '_' && c != '.' &&
            !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') &&
            !(c >= 'A' && c <= 'Z')) {
            size_t j;
            zend_bool known = 0;
            if (c == '[' || c == '^') {
                hazard = 1;      /* not safely listable in [..] */
            }
            for (j = 0; j < spn; j++) {
                if (sp[j] == (char)c) {
                    known = 1;
                    break;
                }
            }
            if (!known) {
                if (spn < sizeof(sp)) {
                    sp[spn++] = (char)c;
                }
                specials++;
            }
        }
    }

    /* JWT shape: three dot-separated base64url segments. */
    if (dots == 2 && b64url && has_upper && has_lower && has_digit &&
        shown >= 16) {
        return strdup("[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+");
    }

    /* Compose the observed character classes for a bracket expression. */
    if (has_upper && o + 3 < sizeof(ccl)) {
        ccl[o++] = 'A'; ccl[o++] = '-'; ccl[o++] = 'Z';
    }
    if (has_lower && o + 3 < sizeof(ccl)) {
        ccl[o++] = 'a'; ccl[o++] = '-'; ccl[o++] = 'z';
    }
    if (has_digit && o + 3 < sizeof(ccl)) {
        ccl[o++] = '0'; ccl[o++] = '-'; ccl[o++] = '9';
    }
    ccl[o] = '\0';

    if (alnum_only && o > 0) {
        snprintf(buf, sizeof(buf), "[%s]{%zu%s}", ccl, shown, rep);
        return strdup(buf);
    }
    if (hex_lower && has_digit && has_lower && !has_upper) {
        snprintf(buf, sizeof(buf), "[0-9a-f]{%zu%s}", shown, rep);
        return strdup(buf);
    }
    if (hex_mixed && has_digit && (has_lower || has_upper)) {
        snprintf(buf, sizeof(buf), "[0-9a-fA-F]{%zu%s}", shown, rep);
        return strdup(buf);
    }
    if (b64url && spn == 0 && o > 0) {
        /* Only alnum plus the - _ . separators (base64url-style token):
         * observed classes plus the separators actually present. */
        if (has_underscore && o + 1 < sizeof(ccl)) {
            ccl[o++] = '_';
        }
        if (has_dot && o + 1 < sizeof(ccl)) {
            ccl[o++] = '.';
        }
        if (has_dash && o + 1 < sizeof(ccl)) {
            ccl[o++] = '-';      /* '-' last: literal, not a range */
        }
        ccl[o] = '\0';
        snprintf(buf, sizeof(buf), "[%s]{%zu%s}", ccl, shown, rep);
        return strdup(buf);
    }

    /* Generic: list the distinct printable specials (max 8) alongside
     * the observed classes. */
    if (specials > 0 && specials <= 8 && !has_space && printable &&
        !hazard && o > 0) {
        size_t j;
        for (j = 0; j < spn && o + 1 < sizeof(ccl); j++) {
            char c = sp[j];
            if (c == ']') {
                /* ']' must be the first character of a bracket
                 * expression; shift the classes one right. */
                if (o + 1 < sizeof(ccl)) {
                    memmove(ccl + 1, ccl, o);
                    ccl[0] = ']';
                    o++;
                }
                continue;
            }
            ccl[o++] = c;
        }
        if (has_underscore && o + 1 < sizeof(ccl)) {
            ccl[o++] = '_';
        }
        if (has_dot && o + 1 < sizeof(ccl)) {
            ccl[o++] = '.';
        }
        if (has_dash && o + 1 < sizeof(ccl)) {
            ccl[o++] = '-';      /* '-' last: literal, not a range */
        }
        ccl[o] = '\0';
        snprintf(buf, sizeof(buf), "[%s]{%zu%s}", ccl, shown, rep);
        return strdup(buf);
    }
    if (!has_space && printable) {
        snprintf(buf, sizeof(buf), "[^[:space:]]{%zu%s}", shown, rep);
        return strdup(buf);
    }
    snprintf(buf, sizeof(buf), ".{%zu%s}", shown, rep);
    return strdup(buf);
}

/* Render one request-variable VALUE for the vars field (the switch
 * shared by the plain and the redacted paths). */
static void guard_append_value_render(smart_str *out, zval *v)
{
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
                /* Redacted: show an ERE shape of the value (see
                 * guard_secret_shape()) instead of a bare "***" so a
                 * whitelist rule can be written straight from the log
                 * line. */
                smart_str tmp = {0};
                char *shape;
                guard_append_value_render(&tmp, v);
                smart_str_0(&tmp);
                shape = tmp.s ? guard_secret_shape(ZSTR_VAL(tmp.s),
                                                   ZSTR_LEN(tmp.s))
                              : NULL;
                smart_str_append(out, k);
                smart_str_appendc(out, '=');
                if (shape) {
                    smart_str_appendl(out, shape, strlen(shape));
                    free(shape);
                } else {
                    smart_str_appendl(out, "(redacted)", 10);
                }
                if (tmp.s) {
                    zend_string_release(tmp.s);
                }
            } else {
                if (k) {
                    smart_str_append(out, k);
                    smart_str_appendc(out, '=');
                }
                guard_append_value_render(out, v);
            }
            n++;
        } ZEND_HASH_FOREACH_END();
        smart_str_appendc(out, ']');
    }
}

/* --------------------------------------------------------------------- */
/* Structured JSON log lines (guard.log_format=json)                      */
/*                                                                       */
/* Same information as the text format, one JSON object per line, so     */
/* log shippers (Filebeat/Vector/fluent-bit) and SIEM pipelines get      */
/* typed fields without splitting on " | " and un-escaping.  The line    */
/* is built with the same single smart_str buffer the text format's      */
/* fprintf consumes — no extra pass, and the cost is only paid on the    */
/* logged-event path.  Field values are the RAW values (the text format  */
/* escapes "|", "<>" and controls for its own column safety; JSON has    */
/* its own escaping below).  Bytes >= 0x80 pass through untouched: the   */
/* subject strings are arbitrary PHP argument bytes and re-encoding      */
/* them would be lossy.                                                  */
/* --------------------------------------------------------------------- */

static void guard_json_append_str(smart_str *out, const char *s, size_t len)
{
    smart_str_appendc(out, '"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  smart_str_appendl(out, "\\\"", 2); break;
            case '\\': smart_str_appendl(out, "\\\\", 2); break;
            case '\b': smart_str_appendl(out, "\\b", 2); break;
            case '\f': smart_str_appendl(out, "\\f", 2); break;
            case '\n': smart_str_appendl(out, "\\n", 2); break;
            case '\r': smart_str_appendl(out, "\\r", 2); break;
            case '\t': smart_str_appendl(out, "\\t", 2); break;
            default:
                if (c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", (unsigned)c);
                    smart_str_appendl(out, b, 6);
                } else {
                    smart_str_appendc(out, (char)c);
                }
                break;
        }
    }
    smart_str_appendc(out, '"');
}

/* A field that is absent (NULL) becomes JSON null; every line carries
 * the same key set so downstream schemas stay stable. */
static void guard_json_append_opt(smart_str *out, const char *s)
{
    if (!s) {
        smart_str_appendl(out, "null", 4);
    } else {
        guard_json_append_str(out, s, strlen(s));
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

zend_bool guard_is_cli_sapi(void)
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
        /* openlog() and syslog() never report failures: without a
         * syslog daemon listening on /dev/log every message is
         * silently dropped, so log_channel=syslog|both would quietly
         * lose all BLOCK events.  Probe the socket once (openlog only
         * queues messages — the daemon socket is what matters) so the
         * misconfiguration surfaces in the PHP error log.  One-shot:
         * a daemon started later still receives messages (glibc
         * retries the connection), but the warning stays. */
        {
            int s = socket(AF_UNIX, SOCK_DGRAM, 0);
            if (s >= 0) {
                struct sockaddr_un sa;
                memset(&sa, 0, sizeof(sa));
                sa.sun_family = AF_UNIX;
                strncpy(sa.sun_path, "/dev/log",
                        sizeof(sa.sun_path) - 1);
                if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                    php_error_docref(NULL, E_WARNING,
                        "guard: log_channel=syslog but no syslog daemon is "
                        "listening on /dev/log; syslog events will be dropped");
                }
                close(s);
            }
        }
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

/* guard.log_buffer — write the request-scoped LOG line buffer out in one
 * go (one lock, one flock, one fwrite, one fflush instead of that set per
 * event).  Called before every synchronous write (keeps the file in
 * chronological order), when the buffer cap is reached, and in
 * RINIT/RSHUTDOWN.  Only ever holds LOG lines, so a process that dies
 * before the flush loses audit rows, never blocking evidence. */
void guard_flush_log_buffer(void)
{
    smart_str buf = GUARD_G(log_buf);
    memset(&GUARD_G(log_buf), 0, sizeof(smart_str));

    if (!buf.s || ZSTR_LEN(buf.s) == 0) {
        smart_str_free(&buf);
        return;
    }

    const char *path = GUARD_G(log_file);
    if (path && *path) {
        GUARD_LOG_LOCK();
        FILE *fp = guard_log_get(path, &guard_log_caches[0]);
        if (fp) {
            flock(fileno(fp), LOCK_EX);
            fwrite(ZSTR_VAL(buf.s), 1, ZSTR_LEN(buf.s), fp);
            fflush(fp);
            flock(fileno(fp), LOCK_UN);
        }
        GUARD_LOG_UNLOCK();
    }
    /* else: the file channel has no path — drop the buffered LOG lines
     * (audit rows only; BLOCK evidence is never buffered). */

    smart_str_free(&buf);
}

/* Drop the request-scoped LOG buffer without writing it (pcntl_fork()
 * child: the inherited copy of the parent's buffered lines would be
 * flushed a second time at the child's shutdown). */
void guard_log_buffer_reset(void)
{
    if (GUARD_G(log_buf).s) {
        zend_string_release(GUARD_G(log_buf).s);
    }
    memset(&GUARD_G(log_buf), 0, sizeof(smart_str));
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

    /* Raw request-scoped values, shared by both log formats (and by the
     * syslog channel).  The text format escapes them below; the JSON
     * format escapes at build time with JSON rules. */
    zend_string *ip_r   = get_server_var("REMOTE_ADDR");
    zend_string *host_r = get_server_var("HTTP_HOST");
    zend_string *uri_r  = get_server_var("REQUEST_URI");
    zend_string *meth_r = get_server_var("REQUEST_METHOD");
    zend_string *ua_r   = get_server_var("HTTP_USER_AGENT");
    /* Referer — frequently the entry point of the exploit chain (the
     * page that linked to the webshell).  Trailing tab field, so the
     * pipe-field count (and every existing parser) is unchanged. */
    zend_string *ref_r  = get_server_var("HTTP_REFERER");

    const zend_bool text_format =
        GUARD_G(log_format) == GUARD_LOG_FORMAT_TEXT;
    /* The escaped copies feed the text line and the syslog excerpt. */
    zend_string *ip = NULL, *host = NULL, *uri = NULL, *meth = NULL,
                *ua = NULL, *ref = NULL;
    if (text_format || do_syslog) {
        ip   = ip_r   ? guard_escape(ZSTR_VAL(ip_r),   ZSTR_LEN(ip_r))
                      : NULL;
        host = host_r ? guard_escape(ZSTR_VAL(host_r), ZSTR_LEN(host_r))
                      : NULL;
        uri  = uri_r  ? guard_escape(ZSTR_VAL(uri_r),  ZSTR_LEN(uri_r))
                      : NULL;
        meth = meth_r ? guard_escape(ZSTR_VAL(meth_r), ZSTR_LEN(meth_r))
                      : NULL;
        ua   = ua_r   ? guard_escape(ZSTR_VAL(ua_r),   ZSTR_LEN(ua_r))
                      : NULL;
        ref  = ref_r  ? guard_escape(ZSTR_VAL(ref_r),  ZSTR_LEN(ref_r))
                      : NULL;
    }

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
    /* putenv() carries secrets (LD_PRELOAD, SMTP passwords, API keys
     * handed to child processes) — redact the VALUE of secret-looking
     * names for the LOG copy only.  Rule matching saw the raw args
     * earlier, so rules are unaffected. */
    char *putenv_redacted = NULL;
    if (func_name && strcmp(func_name, "putenv") == 0) {
        putenv_redacted = guard_redact_putenv_arg(args_str,
                                                  strlen(args_str));
        if (putenv_redacted) {
            args_str = putenv_redacted;
        }
    }

    zend_string *file_esc = NULL;
    zend_string *esc      = NULL;
    zend_string *rule_esc = NULL;
    if (text_format) {
        file_esc = guard_escape(file, strlen(file));
        esc      = guard_escape(args_str, strlen(args_str));
        rule_esc = guard_escape(rule_str ? rule_str : "",
                                rule_str ? strlen(rule_str) : 0);
    }
    /* putenv_redacted stays alive until the line has been written and the
     * syslog excerpt emitted: args_str points at it, and the JSON "args"
     * field and guard_syslog_emit() read args_str below.  (Releasing it
     * here put freed heap bytes into the JSON putenv line and into the
     * syslog excerpt of a blocked putenv.) */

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
        /* The text line pipe-escapes the frame list in place; the JSON
         * line takes the raw string (it has its own escaping). */
        if (bt.s && text_format) {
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

    /* Lazily build the request_id on the first logged event of the
     * request (clean requests never reach this line and never pay for
     * the id).  May come from guard.incoming_request_id_header. */
    guard_ensure_request_id();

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
     * secret-looking keys are redacted before rendering.  The raw
     * rendered value is kept for both formats and escaped per format
     * below (text: pipe-escaping; JSON: JSON string escaping). */
    const char  *vars_ptr = "";
    size_t       vars_len = 0;
    char        *vars_capped = NULL;   /* malloc'd cap copy to free */
    zend_string *vars_src = NULL;      /* rendered smart_str to release */
    zend_bool    vars_captured = 0;
    if (GUARD_G(log_request_vars) && action_str &&
        strcmp(action_str, "BLOCK") == 0) {
        smart_str v = {0};
        guard_append_request_vars(&v);
        smart_str_0(&v);
        if (v.s && ZSTR_LEN(v.s) > 0) {
            vars_src = v.s;
            vars_ptr = ZSTR_VAL(v.s);
            vars_len = ZSTR_LEN(v.s);
            if (guard_args_oversize(vars_len)) {
                vars_capped = guard_cap_args(vars_ptr, vars_len, &vars_len);
                if (vars_capped) {
                    vars_ptr = vars_capped;
                }
            }
            vars_captured = 1;
        } else if (v.s) {
            zend_string_release(v.s);
        }
    }
    /* The exact length is used below: the captured value (and the
     * capped copy) may contain embedded NULs from PHP string values —
     * strlen() would silently drop everything after the first one.
     * Embedded NULs are escaped by guard_escape() / the JSON escaper. */
    zend_string *vars_field = text_format && vars_captured
        ? guard_escape(vars_ptr, vars_len) : NULL;

    if (do_file) {
        /* The complete line is built first: the buffered LOG path and the
         * synchronous write below share exactly these bytes. */
        smart_str linebuf = {0};
        if (text_format) {
        /* Byte-identical to the previous single fprintf() — the field
         * order and separators of the text format are unchanged. */
#define GUARD_LINE_FIELD(str, fallback) do { \
            if (str) { \
                smart_str_appendl(&linebuf, ZSTR_VAL(str), ZSTR_LEN(str)); \
            } else { \
                smart_str_appendl(&linebuf, fallback, sizeof(fallback) - 1); \
            } \
        } while (0)
        smart_str_appendc(&linebuf, '[');
        smart_str_appendl(&linebuf, tb, strlen(tb));
        smart_str_appendl(&linebuf, "] | ", 4);
        smart_str_append_long(&linebuf, (long)pid);
        smart_str_appendl(&linebuf, " | ", 3);
        smart_str_appendl(&linebuf, reqid, strlen(reqid));
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(ip, "-");
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(host, "-");
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(uri, "-");
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(meth, "-");
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(ua, "-");
        smart_str_appendl(&linebuf, " | ", 3);
        {
            const char *fn = (func_name && *func_name) ? func_name : "-";
            smart_str_appendl(&linebuf, fn, strlen(fn));
        }
        smart_str_appendl(&linebuf, " | ", 3);
        {
            const char *escv = esc ? ZSTR_VAL(esc) : "";
            smart_str_appendl(&linebuf, escv, strlen(escv));
        }
        smart_str_appendl(&linebuf, " | ", 3);
        GUARD_LINE_FIELD(file_esc, "-");
        smart_str_appendc(&linebuf, ':');
        smart_str_append_long(&linebuf, (long)line);
        smart_str_appendl(&linebuf, " | ", 3);
        {
            const char *act = (action_str && *action_str) ? action_str : "-";
            smart_str_appendl(&linebuf, act, strlen(act));
        }
        smart_str_appendc(&linebuf, '\t');
        {
            const char *rv = rule_esc ? ZSTR_VAL(rule_esc) : "";
            smart_str_appendl(&linebuf, rv, strlen(rv));
        }
        smart_str_appendc(&linebuf, '\t');
        {
            const char *btv = (bt.s && ZSTR_VAL(bt.s)) ? ZSTR_VAL(bt.s) : "";
            smart_str_appendl(&linebuf, btv, strlen(btv));
        }
        smart_str_appendc(&linebuf, '\t');
        GUARD_LINE_FIELD(vars_field, "");
        smart_str_appendc(&linebuf, '\t');
        GUARD_LINE_FIELD(ref, "");
        smart_str_appendc(&linebuf, '\n');
        smart_str_0(&linebuf);
#undef GUARD_LINE_FIELD
        } else {
        /* guard.log_format=json: one JSON object per line.  Same
         * fields as the text format, typed; null for absent request
         * fields.  Built into the same single smart_str as the text
         * line — the identical allocation profile. */
        smart_str_appendl(&linebuf, "{\"ts\":", 6);
        guard_json_append_str(&linebuf, tb, strlen(tb));
        smart_str_appendl(&linebuf, ",\"pid\":", 7);
        smart_str_append_long(&linebuf, (long)pid);
        smart_str_appendl(&linebuf, ",\"request_id\":", 14);
        guard_json_append_str(&linebuf, reqid, strlen(reqid));
        smart_str_appendl(&linebuf, ",\"ip\":", 6);
        guard_json_append_opt(&linebuf, ip_r ? ZSTR_VAL(ip_r) : NULL);
        smart_str_appendl(&linebuf, ",\"host\":", 8);
        guard_json_append_opt(&linebuf, host_r ? ZSTR_VAL(host_r) : NULL);
        smart_str_appendl(&linebuf, ",\"uri\":", 7);
        guard_json_append_opt(&linebuf, uri_r ? ZSTR_VAL(uri_r) : NULL);
        smart_str_appendl(&linebuf, ",\"method\":", 10);
        guard_json_append_opt(&linebuf, meth_r ? ZSTR_VAL(meth_r) : NULL);
        smart_str_appendl(&linebuf, ",\"user_agent\":", 14);
        guard_json_append_opt(&linebuf, ua_r ? ZSTR_VAL(ua_r) : NULL);
        smart_str_appendl(&linebuf, ",\"func\":", 8);
        guard_json_append_str(&linebuf,
            (func_name && *func_name) ? func_name : "-",
            (func_name && *func_name) ? strlen(func_name) : 1);
        smart_str_appendl(&linebuf, ",\"args\":", 8);
        guard_json_append_str(&linebuf, args_str, strlen(args_str));
        smart_str_appendl(&linebuf, ",\"file\":", 8);
        guard_json_append_str(&linebuf, file, strlen(file));
        smart_str_appendl(&linebuf, ",\"line\":", 8);
        smart_str_append_long(&linebuf, (long)line);
        smart_str_appendl(&linebuf, ",\"action\":", 10);
        guard_json_append_str(&linebuf,
            (action_str && *action_str) ? action_str : "-",
            (action_str && *action_str) ? strlen(action_str) : 1);
        smart_str_appendl(&linebuf, ",\"rule\":", 8);
        guard_json_append_str(&linebuf, rule_str ? rule_str : "",
                              rule_str ? strlen(rule_str) : 0);
        smart_str_appendl(&linebuf, ",\"backtrace\":", 13);
        if (bt.s) {
            guard_json_append_str(&linebuf, ZSTR_VAL(bt.s), ZSTR_LEN(bt.s));
        } else {
            smart_str_appendl(&linebuf, "null", 4);
        }
        smart_str_appendl(&linebuf, ",\"request_vars\":", 16);
        if (vars_captured) {
            guard_json_append_str(&linebuf, vars_ptr, vars_len);
        } else {
            smart_str_appendl(&linebuf, "null", 4);
        }
        smart_str_appendl(&linebuf, ",\"referer\":", 11);
        guard_json_append_opt(&linebuf, ref_r ? ZSTR_VAL(ref_r) : NULL);
        smart_str_appendc(&linebuf, '}');
        smart_str_appendc(&linebuf, '\n');
        smart_str_0(&linebuf);
        }

        zend_bool is_log_line =
            action_str && strcmp(action_str, "LOG") == 0;
        zend_bool buffered =
            is_log_line && GUARD_G(log_buffer) &&
            path == GUARD_G(log_file);

        if (buffered) {
            /* Zero-overhead path: no lock, no stream open, no flock, no
             * fflush — the line joins the request-scoped buffer, which is
             * written in one go at request end (RSHUTDOWN), when the
             * buffer cap is reached, or before the next synchronous line. */
            if (linebuf.s && ZSTR_LEN(linebuf.s) > 0) {
                smart_str_appendl(&GUARD_G(log_buf),
                                  ZSTR_VAL(linebuf.s), ZSTR_LEN(linebuf.s));
            }
            smart_str_free(&linebuf);
            if (GUARD_G(log_buffer_size) > 0 &&
                GUARD_G(log_buf).s &&
                ZSTR_LEN(GUARD_G(log_buf).s) >=
                    (size_t)GUARD_G(log_buffer_size)) {
                guard_flush_log_buffer();   /* cap reached: write now */
            }
        } else {
            /* Chronological order: buffered LOG lines are written before
             * this synchronous line.  BLOCK / ALLOW / TRUNCATED are never
             * buffered — forensic evidence must survive a crash or kill. */
            guard_flush_log_buffer();
            GUARD_LOG_LOCK();
            FILE *fp = guard_log_get(path, cache);
            if (fp) {
                flock(fileno(fp), LOCK_EX);
                if (linebuf.s && ZSTR_LEN(linebuf.s) > 0) {
                    fwrite(ZSTR_VAL(linebuf.s), 1, ZSTR_LEN(linebuf.s), fp);
                }
                /* The stream is cached across requests: flush inside the
                 * lock so the complete line reaches the file while the
                 * flock is held (the previous open-per-line code flushed
                 * via fclose). */
                fflush(fp);
                flock(fileno(fp), LOCK_UN);
            }
            GUARD_LOG_UNLOCK();
            smart_str_free(&linebuf);
        }
    }

    if (do_syslog) {
        guard_syslog_emit(func_name, args_str, rule_str, reqid, ip, uri);
    }

    if (putenv_redacted) {
        free(putenv_redacted);      /* last reader of args_str is done */
    }
    if (esc) {
        zend_string_release(esc);
    }
    if (rule_esc) {
        zend_string_release(rule_esc);
    }
    if (bt.s) {
        zend_string_release(bt.s);
    }
    if (vars_field) {
        zend_string_release(vars_field);
    }
    if (vars_capped) {
        free(vars_capped);
    }
    if (vars_src) {
        zend_string_release(vars_src);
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