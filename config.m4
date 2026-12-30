PHP_ARG_ENABLE(guard, whether to enable php-guard support,
[  --enable-guard        Enable php-guard support])

if test "$PHP_GUARD" != "no"; then

  dnl pthread is required unconditionally (not only under ZTS):
  dnl GUARD_LOG_LOCK serializes log writes on every build, and GUARD_LOCK
  dnl (ZTS builds only) uses the same pthread primitive.
  AC_CHECK_HEADERS([pthread.h], [], [
    AC_MSG_ERROR([php-guard requires pthread.h (POSIX threads)])
  ])

  dnl glibc >= 2.34 has pthread_mutex_lock in libc itself; only fall back
  dnl to -lpthread when the plain libc symbol is not found.
  AC_CHECK_FUNC([pthread_mutex_lock], [], [
    AC_CHECK_LIB([pthread], [pthread_mutex_lock], [
      PHP_ADD_LIBRARY([pthread], 1, [GUARD_SHARED_LIBADD])
    ], [
      AC_MSG_ERROR([php-guard requires POSIX threads (libpthread)])
    ])
  ])
  PHP_SUBST([GUARD_SHARED_LIBADD])

  dnl Optional Linux-only headers used by the request-id source and the
  dnl getrandom(2) path; both have runtime fallbacks in the code.
  AC_CHECK_HEADERS([sys/random.h sys/syscall.h])

  dnl The request-id generator's primary source is getrandom(2) via
  dnl syscall(SYS_getrandom).  If the syscall is unavailable but
  dnl /dev/urandom is present (it always is on Linux), the fd fallback
  dnl handles it at runtime.  Only warn at configure time so the operator
  dnl knows the platform is degraded before building.
  if test "$ac_cv_header_sys_random_h" != "yes" ||
     test "$ac_cv_header_sys_syscall_h" != "yes"; then
    AC_MSG_WARN([sys/random.h or sys/syscall.h not found; request_id will use /dev/urandom])
  fi

  dnl guard.c         module entry, INI table, hooks, request-id
  dnl guard_log.c     escaping + log file/syslog writer
  dnl guard_policy.c  hardened policy/INI file handling
  dnl guard_rules.c   rule grammar, loading and matching
  PHP_NEW_EXTENSION(guard, guard.c guard_log.c guard_policy.c guard_rules.c, $ext_shared)
fi
