/* guard_rules.h — public interface of the rule engine (guard_rules.c).
 * Included by guard_internal.h after the shared type declarations. */
#ifndef GUARD_RULES_H
#define GUARD_RULES_H

/* (Re)load rules.conf + whitelist.conf, rebuild the need-flags and the
 * per-function index.  Takes GUARD_LOCK itself. */
void guard_load_rules(void);

/* Free all rules/whitelist entries and the index (MSHUTDOWN and reload). */
void guard_free_rules(void);

/* Build the per-call match context (file, headers, backtrace_file) from
 * the hook's execute_data. */
void guard_ctx_init(guard_match_ctx *ctx,
                    zend_execute_data *execute_data,
                    const char *alt_file);

/* Whitelist check.  Caller must hold GUARD_LOCK(). */
int guard_whitelist_allows(const char *func_name, const char *args_str,
                           guard_match_ctx *ctx);

/* Scan the loaded rules for func_name/args_str.  Caller must hold
 * GUARD_LOCK().  Returns 1 when a blocking rule matched; rule_out (may be
 * NULL) receives the malloc'd rule text to report. */
int guard_scan_rules(const char *func_name, const char *args_str,
                     guard_match_ctx *ctx, char **rule_out);

/* Args regex + every field condition of one rule/whitelist entry.  The
 * caller has already matched the function name; caller must hold
 * GUARD_LOCK().  Used by guard_scan_rules() and by the include/require
 * visibility hook in guard.c. */
int guard_rule_matches(const guard_rule *r, const char *args_str,
                       guard_match_ctx *ctx);

/* Store a private malloc'd copy of s into *slot (ownership: caller frees;
 * NULL slot is ignored). */
void guard_rule_set(char **slot, const char *s);

#endif /* GUARD_RULES_H */
