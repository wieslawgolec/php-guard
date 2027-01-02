/* guard_log.h — public interface of the log subsystem (guard_log.c).
 * Included by guard_internal.h after the shared type declarations. */
#ifndef GUARD_LOG_H
#define GUARD_LOG_H

/* Look up a string $_SERVER entry (also consults the symbol-table copy
 * that CLI scripts and rebuilt superglobals use). */
zend_string *get_server_var(const char *key);

/* Escape one field for the guard log: newlines/tabs/backslash as \X
 * sequences, '|' (the field separator), "<>" (HTML/log injection) and
 * other C0 controls + DEL as \xNN. */
zend_string *guard_escape(const char *s, size_t len);

/* guard.max_arg_length helpers. */
zend_bool guard_args_oversize(size_t len);
char *guard_cap_args(const char *s, size_t len, size_t *out_len);

/* Force the _SERVER auto-global to be materialized. */
void ensure_server_loaded(void);

/* Non-zero when running under the cli or phpdbg SAPI (used by the
 * offline rule tester, which must never run inside a web request). */
zend_bool guard_is_cli_sapi(void);

/* One formatted guard log line (file channel and/or syslog channel). */
void guard_write_log(
    const char *path,
    const char *action,
    const char *rule,
    const char *func_name,
    const char *args_str,
    zend_execute_data *execute_data,
    const char *alt_file,
    uint32_t alt_line
);

/* Close the cached log streams (MSHUTDOWN). */
void guard_log_close_caches(void);

/* Discard the request-scoped LOG buffer without writing it — called in a
 * pcntl_fork() child, whose copy of the parent's buffered lines must not
 * be flushed a second time. */
void guard_log_buffer_reset(void);

#endif /* GUARD_LOG_H */
