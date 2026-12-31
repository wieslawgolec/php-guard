#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "guard_internal.h"

/* guard_rules.c — rule engine of php-guard: rule-line tokenizer, condition
 * parser, rule/whitelist loading, the per-function index and matching.
 * Prototypes in guard_rules.h; shared declarations in guard_internal.h. */

/* ZTS mutex protecting the shared rule data (declared in
 * guard_internal.h). */
#ifdef ZTS
pthread_mutex_t guard_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif


/* Shared rule/whitelist state (extern declarations in guard_internal.h).
 * Mutation happens under GUARD_LOCK; readers that need consistency hold
 * it too. */
guard_rule *rules       = NULL;
int            rules_count = 0;
int            rules_cap   = 0;

guard_rule *whitelist       = NULL;
int            whitelist_count = 0;
int            whitelist_cap   = 0;

/* Set when any loaded rule's function name is exactly "include" (used by
 * the log-only include/require visibility hook; recomputed on every rule
 * load).  When no include rules exist the hook only logs paths that hit
 * a built-in suspicious-path indicator; when include rules exist they are
 * evaluated in full. */
atomic_int guard_include_rules_present = 0;   /* read unlocked by the
                                                 * include hook */

atomic_int guard_need_headers = 0;
atomic_int guard_need_bt_file = 0;

/* Rule/whitelist tokenizer and index limits (used only in this file). */
#define GUARD_MAX_RULE_TOKENS 32
typedef struct {
    int *indices;
    int  count;
    int  cap;
} rule_indices;

static HashTable by_func_hash;
static zend_bool by_func_hash_valid = 0;

/* Indices of rules whose function name is "*".  They cannot live in the
 * by-function hash, so guard_build_hash() collects them into this small
 * side list and guard_scan_rules() walks it linearly after the hash
 * lookup — previously a single "*" line disabled the hash for the whole
 * ruleset.  Guarded by GUARD_LOCK like the rest of the rule state. */
static int *guard_star_rules = NULL;
static int  guard_star_rules_count = 0;

#define GUARD_HASH_THRESHOLD 200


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


/* Defined below with the field-condition machinery. */
static void guard_rule_clear(guard_rule *r);

void guard_free_rules(void)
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
    if (guard_star_rules) {
        free(guard_star_rules);
        guard_star_rules = NULL;
    }
    guard_star_rules_count = 0;
}

/* --------------------------------------------------------------------- */
/* Field conditions: tokenizer, parsing, per-request context and matching */
/* --------------------------------------------------------------------- */


static void guard_free_tokens(char **tokens, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        free(tokens[i]);
    }
}

/* --------------------------------------------------------------------- */
/* Rule regex engine: PCRE2 (JIT) when built --enable-guard-pcre2 and     */
/* libpcre2-8 is present, POSIX regcomp/regexec otherwise.  Both engines  */
/* take the same rule grammar (POSIX ERE, GNU extensions in practice)     */
/* and answer the same single question: does the pattern match anywhere   */
/* in the subject.  See the PCRE2 block comment in guard_internal.h.      */
/* --------------------------------------------------------------------- */

/* Compile r->pattern into r.  Returns 0 on success, -1 on failure
 * (regex_ok stays 0; the loader warns and skips the rule, exactly as
 * the POSIX path always did). */
static int guard_rule_regex_compile(guard_rule *r, int lineno, const char *path)
{
#ifdef HAVE_GUARD_PCRE2
    int       errcode = 0;
    PCRE2_SIZE erroffset = 0;

    r->pcre2_code = pcre2_compile((PCRE2_SPTR)r->pattern,
                                   PCRE2_ZERO_TERMINATED,
                                   0,            /* default options: byte
                                                  * oriented (no PCRE2_UTF —
                                                  * subjects are arbitrary
                                                  * argument bytes, and a
                                                  * UTF validity error would
                                                  * fail the match open) */
                                   &errcode, &erroffset, NULL);
    if (!r->pcre2_code) {
        PCRE2_UCHAR msg[256];
        pcre2_get_error_message(errcode, msg, sizeof(msg));
        php_error_docref(NULL, E_WARNING,
            "guard: PCRE2 compile error '%s' at offset %lu on line %d of %s",
            (const char *)msg, (unsigned long)erroffset, lineno, path);
        return -1;
    }
    /* Best effort: when the host libpcre2 has JIT support the compiled
     * pattern gets a JIT machine and pcre2_match() uses it automatically.
     * Without JIT the interpreter still matches, so a failure here is
     * not a rule failure. */
    pcre2_jit_compile(r->pcre2_code, PCRE2_JIT_COMPLETE);
    r->pcre2_match = pcre2_match_data_create_from_pattern(r->pcre2_code,
                                                          NULL);
    if (!r->pcre2_match) {
        pcre2_code_free(r->pcre2_code);
        r->pcre2_code = NULL;
        return -1;
    }
    return 0;
#else
    (void)lineno;
    (void)path;
    return regcomp(&r->regex, r->pattern,
                   REG_EXTENDED | REG_NOSUB) == 0 ? 0 : -1;
#endif
}

/* Release the compiled regex of a rule (loader rejection, reload,
 * MSHUTDOWN). */
static void guard_rule_regex_free(guard_rule *r)
{
#ifdef HAVE_GUARD_PCRE2
    if (r->pcre2_match) {
        pcre2_match_data_free(r->pcre2_match);
        r->pcre2_match = NULL;
    }
    if (r->pcre2_code) {
        pcre2_code_free(r->pcre2_code);
        r->pcre2_code = NULL;
    }
#else
    if (r->regex_ok && !r->is_wildcard) {
        regfree(&r->regex);
    }
#endif
}

/* Does the compiled pattern of r match anywhere in args (NUL-terminated
 * argument string)?  Callers hold GUARD_LOCK(), so the shared per-rule
 * pcre2_match_data is never used concurrently. */
static int guard_rule_regex_match(const guard_rule *r, const char *args)
{
#ifdef HAVE_GUARD_PCRE2
    if (!r->pcre2_code || !r->pcre2_match) {
        return 0;
    }
    return pcre2_match(r->pcre2_code,
                       (PCRE2_SPTR)args, PCRE2_ZERO_TERMINATED,
                       0, 0, r->pcre2_match, NULL) >= 0;
#else
    return regexec(&r->regex, args, 0, NULL, 0) == 0;
#endif
}

/* Release every heap pointer owned by a rule (used both when a rule line
 * is rejected at load time and by guard_free_rules()). */
static void guard_rule_clear(guard_rule *r)
{
    int i;
    guard_rule_regex_free(r);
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
 * or a too-long token, -2 on an unterminated quote, -3 when the line has
 * more than max_tokens tokens.  Tokens are malloc'd copies; the caller
 * frees them with guard_free_tokens(). */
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
                if (tcount >= max_tokens) { rc = -3; goto out; }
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
        if (tcount >= max_tokens) { rc = -3; goto out; }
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

/* Name form of an HTTP_* server key suffix for the serialized blob.
 * All-lowercase (and '_' folded to '-') so blob patterns agree with
 * named-header lookups. */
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

void guard_ctx_init(guard_match_ctx *ctx,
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
int guard_rule_matches(const guard_rule *r, const char *args_str,
                              guard_match_ctx *ctx)
{
    int i;

    if (!r->regex_ok) {
        return 0;
    }
    if (!r->is_wildcard && !guard_rule_regex_match(r, args_str)) {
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
            if (nt == -3) {
                /* guard_tokenize_rule() caps the token count, so the
                 * only way to see more than GUARD_MAX_RULE_TOKENS is the
                 * explicit -3 return above. */
                php_error_docref(NULL, E_WARNING,
                    "guard: line %d of %s has more than %d tokens "
                    "(conditions capped); rule ignored",
                    lineno, path, GUARD_MAX_RULE_TOKENS);
            } else {
                php_error_docref(NULL, E_WARNING,
                    "guard: %s on line %d of %s; rule ignored",
                    nt == -2 ? "unterminated quote"
                             : "token too long or out of memory",
                    lineno, path);
            }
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
        } else if (guard_rule_regex_compile(r, lineno, path) == 0) {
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
    if (guard_star_rules) {
        free(guard_star_rules);
        guard_star_rules = NULL;
    }
    guard_star_rules_count = 0;

    if (by_func_hash_valid) {
        zend_hash_destroy(&by_func_hash);
        by_func_hash_valid = 0;
    }

    if (rules_count < GUARD_HASH_THRESHOLD) {
        return;              /* small ruleset: guard_scan_rules stays linear */
    }

    /* "*" function rules cannot be indexed by name; collect them into the
     * side list instead of disabling the hash for every other rule.  On
     * allocation failure leave the hash unbuilt: the linear scan path in
     * guard_scan_rules() evaluates every rule, so wildcard rules are
     * never silently skipped (fail-safe). */
    int nstar = 0;
    for (int i = 0; i < rules_count; i++) {
        if (strcmp(rules[i].function_name, "*") == 0) {
            nstar++;
        }
    }
    if (nstar > 0) {
        guard_star_rules = malloc(sizeof(int) * (size_t)nstar);
        if (!guard_star_rules) {
            return;
        }
        int n = 0;
        for (int i = 0; i < rules_count; i++) {
            if (strcmp(rules[i].function_name, "*") == 0) {
                guard_star_rules[n++] = i;
            }
        }
        guard_star_rules_count = n;
    }

    zend_hash_init(&by_func_hash, rules_count * 2, NULL, guard_rule_indices_dtor, 0);
    for (int i = 0; i < rules_count; i++) {
        const char *fn = rules[i].function_name;
        if (strcmp(fn, "*") == 0) {
            continue;        /* indexed via guard_star_rules above */
        }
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

void guard_load_rules(void)
{
    GUARD_LOCK();
    guard_free_rules();
    guard_load_file(GUARD_G(rules_file),     &rules,     &rules_count,     &rules_cap);
    guard_load_file(GUARD_G(whitelist_file), &whitelist, &whitelist_count, &whitelist_cap);
    guard_update_need_flags();

    atomic_store_explicit(&guard_include_rules_present, 0,
                          memory_order_relaxed);
    for (int i = 0; i < rules_count; i++) {
        if (strcmp(rules[i].function_name, "include") == 0) {
            atomic_store_explicit(&guard_include_rules_present, 1,
                                  memory_order_relaxed);
            break;
        }
    }

    guard_build_hash();
    GUARD_UNLOCK();
}

int guard_whitelist_allows(const char *func_name, const char *args_str,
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
void guard_rule_set(char **slot, const char *s)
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
int guard_scan_rules(const char *func_name, const char *args_str,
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
        /* "*" function rules are not in the hash; evaluate them after the
         * named rules (guard_build_hash() collects their indices).  The
         * fail-safe ordering is preserved: a matching blocking star rule
         * still wins over an earlier action=log match, and a blocking
         * named rule short-circuits the star pass below.  The only
         * ordering difference to a fully linear scan is that a
         * non-blocking (action=log) named rule is preferred over a
         * non-blocking star rule even when the star rule appears first
         * in the file. */
        if (!blocked) {
            for (int s = 0; s < guard_star_rules_count; s++) {
                int idx = guard_star_rules[s];
                if (idx < 0 || idx >= rules_count) continue;
                guard_rule *r = &rules[idx];
                if (guard_rule_matches(r, args_str, ctx)) {
                    if (r->action_log) {
                        if (!log_rule) {
                            log_rule = strdup(r->pattern ?
                                              r->pattern : "");
                        }
                        continue;   /* fail-safe: keep scanning */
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