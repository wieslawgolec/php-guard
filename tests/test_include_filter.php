<?php
// tests/test_include_filter.php
//
// guard.include_filter: opt-in prefix/wrapper prefilter for the
// include/require visibility hook.  When set, only paths matching one of
// the configured prefixes (or containing "://" for the "://" entry)
// reach the indicator scan, the include rules and the log.  Framework
// autoload paths are skipped entirely.
//
// Requires:
//   -d guard.mode=log
//   -d guard.include_hook=1
//   -d guard.include_filter=/tmp/,://
//   -d guard.allow_runtime_reload=1
//   -d guard.rules_file=<file this test writes>
//   -d guard.log_file=<test-owned log path>
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>
//
// The log is append-only within the run (the extension caches the log
// fd; deleting the file mid-run would keep writes in the unlinked
// inode), so every check reads the accumulated log instead of starting
// from an empty one.

if (!extension_loaded('guard')) {
    echo "SKIP: guard not loaded\n";
    exit(0);
}

$filter = ini_get('guard.include_filter');
if (!$filter) {
    echo "FAIL: guard.include_filter not set\n";
    exit(1);
}

$rules_path = ini_get('guard.rules_file');
$log_path   = ini_get('guard.log_file');

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

/* Work dir outside /tmp: paths there must be skipped by the filter
 * (they match no prefix).  A /tmp-staged file must be logged. */
$work = __DIR__ . '/guard-inclfilter-work-' . getmypid();
@mkdir($work . '/guarded', 0755, true);
file_put_contents($work . '/guarded/inside.php', "<?php echo 'x';\n");
$staged = sys_get_temp_dir() . '/guard-inclfilter-' . getmypid() . '.php';
file_put_contents($staged, "<?php echo 'staged-ok';\n");

/* include rule for the "guarded" directory: without a filter this
 * WOULD produce a log line; with the filter narrowed to /tmp/ and ://
 * the rule never runs for work-dir paths. */
file_put_contents($rules_path, "include\t(^|/)guarded/\n");
guard_reload();

@unlink($log_path);

/* 1. include of a /tmp-staged file IS logged (prefix match /tmp/). */
ob_start(); require $staged; ob_end_clean();
$log = @file_get_contents($log_path);
check('include of /tmp-staged file is logged through the filter',
      $log !== false && strpos($log, '| include | ' . $staged . ' |') !== false);

/* 2. include of a stream wrapper IS logged ("://" entry). */
$before = substr_count((string) @file_get_contents($log_path), '| include |');
ob_start();
$r = @include 'php://filter/read=string.tolower/resource=' . $staged;
ob_end_clean();
$log = (string) @file_get_contents($log_path);
check('include of a php:// wrapper is logged through the filter',
      strpos($log, '| include | php://filter') !== false &&
      substr_count($log, '| include |') === $before + 1);

/* 3. include of a framework-style path (no prefix match) is NOT
     logged, even though an include rule matches it (guarded/).
     Only assertable when the test directory itself does not match a
     filter entry (a checkout under /tmp/ would match the /tmp/ prefix,
     like it trips the built-in indicators in test_include_hook.php). */
$work_matches_filter = false;
foreach (explode(',', $filter) as $entry) {
    $entry = trim($entry);
    if ($entry === '' || $entry === '://') {
        $work_matches_filter = $work_matches_filter
            || strpos($work, '://') !== false;
        continue;
    }
    if (strncmp($work, $entry, strlen($entry)) === 0) {
        $work_matches_filter = true;
    }
}
if ($work_matches_filter) {
    echo "SKIP: benign include not logged (test dir matches a filter entry)\n";
} else {
    $before = substr_count((string) @file_get_contents($log_path), '| include |');
    ob_start(); require $work . '/guarded/inside.php'; ob_end_clean();
    $log = (string) @file_get_contents($log_path);
    check('non-matching include is skipped by the filter (no log line)',
          substr_count($log, '| include |') === $before);
}

@unlink($work . '/guarded/inside.php');
@unlink($staged);
@rmdir($work . '/guarded');
@rmdir($work);

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
