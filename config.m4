PHP_ARG_ENABLE(guard, whether to enable php-guard support,
[  --enable-guard        Enable php-guard support])

dnl The trailing "no" marks this as a feature flag (not a sub-extension):
dnl without it the phpize harness treats --disable-guard-pcre2 as a
dnl disabled extension and force-reverts it to "yes" in shared builds.
PHP_ARG_ENABLE(guard-pcre2, whether to use PCRE2 (with JIT) for guard rule matching,
[  --enable-guard-pcre2  Use libpcre2-8 (JIT) for rule matching when available
                          (default: auto-detect; falls back to POSIX regexec)], yes, no)

dnl Same feature-flag form as guard-pcre2 (see above).
PHP_ARG_ENABLE(guard-zlib, whether to inflate gzip/zlib payloads during shell normalization,
[  --enable-guard-zlib   Inflate gzip/zlib payloads (base64 -d | gunzip) during
                          shell normalization when zlib is available
                          (default: auto-detect; without zlib the blob is left encoded)], yes, no)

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

  dnl Rule matching engine.  With libpcre2-8 present (the same library
  dnl PHP 7.3+ already loads on distro builds) rules compile through
  dnl pcre2_compile()/pcre2_jit_compile() — usually faster than glibc's
  dnl regexec() and with no additional library footprint when the PHP
  dnl binary links the system shared libpcre2.  Without the
  dnl header/library, or with --disable-guard-pcre2, the extension
  dnl compiles the unchanged POSIX ERE path (regcomp/regexec).
  if test "$PHP_GUARD_PCRE2" != "no"; then
    dnl pcre2.h is a multi-inclusion header: PCRE2_CODE_UNIT_WIDTH must
    dnl be defined before including it, so a plain AC_CHECK_HEADER
    dnl always fails.  Compile a real 8-bit probe instead.
    AC_MSG_CHECKING([for usable 8-bit pcre2.h])
    AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
    ]], [[
pcre2_code *code = 0;
(void)code;
    ]])], [php_guard_pcre2_h=yes], [php_guard_pcre2_h=no])
    AC_MSG_RESULT([$php_guard_pcre2_h])
    AC_CHECK_LIB([pcre2-8], [pcre2_compile_8], [], [])
    if test "$php_guard_pcre2_h" = "yes" &&
       test "$ac_cv_lib_pcre2_8_pcre2_compile_8" = "yes"; then
      AC_DEFINE([HAVE_GUARD_PCRE2], [1],
        [Define to 1 to compile rule matching with libpcre2-8 (JIT) instead of POSIX regexec.])
      PHP_ADD_LIBRARY([pcre2-8], 1, [GUARD_SHARED_LIBADD])
      AC_MSG_NOTICE([guard: using libpcre2-8 (JIT) for rule matching])
    else
      AC_MSG_WARN([pcre2.h or libpcre2-8 not found; falling back to POSIX regexec for rule matching])
    fi
  else
    AC_MSG_NOTICE([guard: guard-pcre2 disabled; using POSIX regexec for rule matching])
  fi

  dnl Payload inflation.  The shell normalizer decodes encoded payloads so
  dnl rules match what the shell will execute; a gzip/zlib blob (the
  dnl `echo <b64> | base64 -d | gunzip | sh` loader shape) can only be
  dnl followed with zlib's inflate().  zlib is auto-detected like PCRE2
  dnl and is optional: without the header/library, or with
  dnl --disable-guard-zlib, compressed payloads simply stay encoded
  dnl (every other decoder works unchanged) and phpinfo() reports
  dnl "Payload inflate => unavailable".  PHP itself almost always links
  dnl the same shared libz, so this adds no new library to the process.
  if test "$PHP_GUARD_ZLIB" != "no"; then
    AC_CHECK_HEADER([zlib.h], [php_guard_zlib_h=yes], [php_guard_zlib_h=no])
    AC_CHECK_LIB([z], [inflateInit2_], [php_guard_zlib_lib=yes], [php_guard_zlib_lib=no])
    if test "$php_guard_zlib_h" = "yes" && test "$php_guard_zlib_lib" = "yes"; then
      AC_DEFINE([HAVE_GUARD_ZLIB], [1],
        [Define to 1 to inflate gzip/zlib payloads during shell normalization.])
      PHP_ADD_LIBRARY([z], 1, [GUARD_SHARED_LIBADD])
      AC_MSG_NOTICE([guard: using zlib to inflate gzip/zlib payloads])
    else
      AC_MSG_WARN([zlib.h or libz not found; gzip/zlib payloads stay encoded during shell normalization])
    fi
  else
    AC_MSG_NOTICE([guard: guard-zlib disabled; gzip/zlib payloads stay encoded])
  fi

  dnl guard.c         module entry, INI table, hooks, request-id
  dnl guard_log.c     escaping + log file/syslog writer
  dnl guard_policy.c  hardened policy/INI file handling
  dnl guard_rules.c   rule grammar, loading and matching
  PHP_NEW_EXTENSION(guard, guard.c guard_log.c guard_policy.c guard_rules.c, $ext_shared)
fi
