#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "guard_internal.h"

/* guard_policy.c — the hardened policy layer of php-guard: ownership and
 * symlink-safe opening of rules/whitelist/policy files, INI parsing and the
 * per-directory policy table.  Prototypes in guard_policy.h; shared
 * declarations in guard_internal.h. */


typedef struct {
    char *path;              /* canonical absolute prefix, no trailing slash */
    size_t path_len;
    zend_long mode;
    char *allow_log_file;    /* NULL means inherit; "" means explicitly unset */
    char *source;            /* file basename, for diagnostics */
} guard_dir_policy;

static guard_dir_policy *guard_dir_policies = NULL;
static int                guard_dir_policy_count = 0;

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

/* getpwnam()/getgrnam() memoization for guard_resolve_owner/group: every
 * rules reload resolves the same guard.policy_owner / guard.policy_group
 * specs twice (rules + whitelist) plus once per policy load.  Callers run
 * under GUARD_LOCK (or at MINIT), so the memo needs no extra locking.
 * Only successful resolutions are memoized; a failed lookup (-2) retries
 * NSS on every load, and a changed spec string always re-resolves. */
static char     *guard_owner_memo_spec  = NULL;
static zend_long guard_owner_memo_value = 0;
static char     *guard_group_memo_spec  = NULL;
static zend_long guard_group_memo_value = 0;

/* Resolve an owner/group spec string to a numeric UID/GID.
 *   "" or "*"  -> -1  (skip the check)
 *   all digits -> numeric value
 *   other      -> getpwnam() / getgrnam()
 *   failure    -> -2  (fail closed: do not load any policy files) */
zend_long guard_resolve_owner(const char *spec)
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
    if (guard_owner_memo_spec && strcmp(guard_owner_memo_spec, spec) == 0) {
        return guard_owner_memo_value;
    }
    struct passwd *pw = getpwnam(spec);
    if (!pw) {
        return -2;                   /* failures are not memoized */
    }
    zend_long uid = (zend_long)pw->pw_uid;
    char *copy = strdup(spec);
    if (copy) {
        free(guard_owner_memo_spec);
        guard_owner_memo_spec  = copy;
        guard_owner_memo_value = uid;
    }
    return uid;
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

int guard_open_secure_file(const char *path,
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

zend_long guard_resolve_group(const char *spec)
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
    if (guard_group_memo_spec && strcmp(guard_group_memo_spec, spec) == 0) {
        return guard_group_memo_value;
    }
    struct group *gr = getgrnam(spec);
    if (!gr) {
        return -2;                   /* failures are not memoized */
    }
    zend_long gid = (zend_long)gr->gr_gid;
    char *copy = strdup(spec);
    if (copy) {
        free(guard_group_memo_spec);
        guard_group_memo_spec  = copy;
        guard_group_memo_value = gid;
    }
    return gid;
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

/* Open the policy directory itself with the same hardening the files
 * inside get: O_NOFOLLOW, owner/group check against policy_owner /
 * policy_group, refusal of world-writable directories.  Without the
 * ownership/mode check a world-writable policy directory on a shared
 * host would let an attacker swap files between the readdir and the
 * openat() passes (the files are still checked, but the directory
 * deserves the same treatment).  A missing directory (-ENOENT) is not
 * an error: no policies are simply loaded. */
static int guard_open_policy_dir(const char *dir,
                                 zend_long want_uid,
                                 zend_long want_gid)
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

    if (want_uid >= 0 && (zend_long)st.st_uid != want_uid) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing policy directory '%s': owner uid=%u, expected %ld",
            dir, (unsigned)st.st_uid, (long)want_uid);
        close(fd);
        return -1;
    }
    if (want_gid >= 0 && (zend_long)st.st_gid != want_gid) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing policy directory '%s': group gid=%u, expected %ld",
            dir, (unsigned)st.st_gid, (long)want_gid);
        close(fd);
        return -1;
    }
    if (st.st_mode & S_IWOTH) {
        php_error_docref(NULL, E_WARNING,
            "guard: refusing policy directory '%s': world-writable", dir);
        close(fd);
        return -1;
    }

    return fd;
}

void guard_load_dir_policies(const char *dir)
{
    if (!dir || !*dir) {
        return;
    }

    zend_long want_uid = guard_resolve_owner(GUARD_G(policy_owner));
    zend_long want_gid = guard_resolve_group(GUARD_G(policy_group));

    if (want_uid == -2) {
      php_error_docref(
          NULL, E_WARNING,
          "guard: policy_owner '%s' cannot be resolved; aborting policy load",
          GUARD_G(policy_owner) ? GUARD_G(policy_owner) : "(null)");
      return;
    }
    if (want_gid == -2) {
      php_error_docref(
          NULL, E_WARNING,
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

    /* Same hardened open as the openat() pass below, so the directory
     * that is enumerated is owner/mode-checked as well. */
    int dirfd = guard_open_policy_dir(dir, want_uid, want_gid);
    if (dirfd < 0) {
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
    int dirfd2 = guard_open_policy_dir(dir, want_uid, want_gid);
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

/* guard.reload_interval > 0: cache of realpath() results for the script
 * path, so the per-request policy lookup needs no syscall once a path has
 * been seen.  Keyed by the exact script path; the whole cache is dropped
 * and re-resolved at most once per interval, which bounds the staleness
 * of a change in the path's symlink topology to guard.reload_interval
 * seconds.  With guard.reload_interval = 0 (the default) the cache is
 * bypassed and realpath() runs on every request, as it always did.
 * Guarded by GUARD_LOCK() (ZTS: RINIT of several threads may compete). */
#define GUARD_POLICY_CACHE_SIZE 8

typedef struct {
    char  *script;     /* SG(request_info).path_translated as seen */
    size_t script_len;
    char  *resolved;   /* realpath() result, owned by the cache */
} guard_policy_cache_entry;

static guard_policy_cache_entry
    guard_policy_cache[GUARD_POLICY_CACHE_SIZE];
static int          guard_policy_cache_next = 0;
static atomic_llong guard_policy_cache_time = 0;

static zend_long guard_policy_mono_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (zend_long)ts.tv_sec;
}

static void guard_policy_cache_flush(void)
{
    for (int i = 0; i < GUARD_POLICY_CACHE_SIZE; i++) {
        free(guard_policy_cache[i].script);
        free(guard_policy_cache[i].resolved);
        memset(&guard_policy_cache[i], 0, sizeof(guard_policy_cache[i]));
    }
    guard_policy_cache_next = 0;
}

/* Canonical form of the script path for the prefix match: the cached
 * realpath() when the interval is set (pointer owned by the cache), or a
 * fresh realpath() the caller must free (NULL when it cannot be resolved). */
static char *guard_policy_resolve(const char *script, int *owned)
{
    size_t len = strlen(script);
    zend_long interval = GUARD_G(reload_interval);
    zend_long now;

    *owned = 1;
    if (interval <= 0) {
        return realpath(script, NULL);      /* historic path */
    }

    now = guard_policy_mono_seconds();
    if (now - atomic_load(&guard_policy_cache_time) >= interval) {
        guard_policy_cache_flush();
        atomic_store(&guard_policy_cache_time, now);
    }
    for (int i = 0; i < GUARD_POLICY_CACHE_SIZE; i++) {
        if (guard_policy_cache[i].script &&
            guard_policy_cache[i].script_len == len &&
            memcmp(guard_policy_cache[i].script, script, len) == 0) {
            *owned = 0;
            return guard_policy_cache[i].resolved;
        }
    }
    {
        char *resolved = realpath(script, NULL);
        char *key;
        guard_policy_cache_entry *e =
            &guard_policy_cache[guard_policy_cache_next];

        if (!resolved) {
            return NULL;                    /* not cached: retry next time */
        }
        key = strdup(script);
        if (!key) {
            free(resolved);
            return NULL;
        }
        free(e->script);
        free(e->resolved);
        e->script     = key;
        e->script_len = len;
        e->resolved   = resolved;
        guard_policy_cache_next =
            (guard_policy_cache_next + 1) % GUARD_POLICY_CACHE_SIZE;
        *owned = 0;
        return resolved;
    }
}

void guard_apply_dir_policy(void)
{
    const char *script = SG(request_info).path_translated;
    char *resolved;
    int owned;

    if (!script || !*script || guard_dir_policy_count == 0) {
        return;
    }

    GUARD_LOCK();
    resolved = guard_policy_resolve(script, &owned);
    if (!resolved) {
        GUARD_UNLOCK();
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
    GUARD_UNLOCK();

    if (owned) {
        free(resolved);
    }
}

void guard_free_dir_policies(void)
{
    /* Also drop the owner/group resolution memo and the realpath cache
     * (MSHUTDOWN). */
    free(guard_owner_memo_spec);
    guard_owner_memo_spec = NULL;
    free(guard_group_memo_spec);
    guard_group_memo_spec = NULL;
    guard_policy_cache_flush();
    atomic_store(&guard_policy_cache_time, 0);

    for (int i = 0; i < guard_dir_policy_count; i++) {
        free(guard_dir_policies[i].path);
        free(guard_dir_policies[i].allow_log_file);
        free(guard_dir_policies[i].source);
    }
    free(guard_dir_policies);
    guard_dir_policies = NULL;
    guard_dir_policy_count = 0;
}