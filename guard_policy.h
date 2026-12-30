/* guard_policy.h — public interface of the policy subsystem
 * (guard_policy.c).  Included by guard_internal.h after the shared type
 * declarations. */
#ifndef GUARD_POLICY_H
#define GUARD_POLICY_H

/* Resolve a guard.policy_owner / guard.policy_group spec to a numeric
 * UID/GID ("" or "*" -> -1, digits -> numeric, name -> getpwnam/getgrnam,
 * unresolvable -> -2, fail closed). */
zend_long guard_resolve_owner(const char *spec);
zend_long guard_resolve_group(const char *spec);

/* Hardened file open: O_NOFOLLOW, regular-file check, owner/group checks,
 * world-writable refusal.  Used by guard_rules.c for rules.conf and
 * whitelist.conf. */
int guard_open_secure_file(const char *path,
                           zend_long want_uid,
                           zend_long want_gid,
                           int *fd_out,
                           struct stat *st_out);

/* Load the guard.policy_dir drop-in files (MINIT). */
void guard_load_dir_policies(const char *dir);

/* Apply the longest-prefix matching directory policy to this request
 * (RINIT, after the INI base values were restored). */
void guard_apply_dir_policy(void);

/* Free the policy table (MSHUTDOWN). */
void guard_free_dir_policies(void);

#endif /* GUARD_POLICY_H */
