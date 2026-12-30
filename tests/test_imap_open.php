<?php
// tests/test_imap_open.php
//
// imap_open() is hooked (the mailbox argument is the c-client
// rsh/ssh RCE vector, CVE-2018-19518).  The hook only exists when the
// imap extension is loaded — CI runs without it, so this test SKIPs
// there; run it with `-d extension=imap.so` (or add `imap` to the
// setup-php extensions list) for real coverage.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<temp>   (written by this test)
//   -d guard.log_file=<temp>
//   -d guard.policy_owner=<uid> / policy_group=<gid> of the test user

$rules_path = ini_get('guard.rules_file');
$log_path   = ini_get('guard.log_file');

if (!function_exists('imap_open')) {
    echo "SKIP: imap extension not loaded\n";
    exit(0);
}
if ($rules_path === '' || $rules_path === false) {
    fwrite(STDERR, "test: guard.rules_file not set\n");
    exit(2);
}

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

file_put_contents($rules_path, "imap_open\t.*\n");
guard_reload();

$thrown = false; $msg = '';
try {
    imap_open('{localhost:143}INBOX', 'user', 'pass');
} catch (Throwable $e) {
    $thrown = true;
    $msg    = $e->getMessage();
}
check('imap_open() is blocked by a rule in block_pattern',
      $thrown && strpos($msg, 'imap_open') !== false);

$log = @file_get_contents($log_path);
$hit = false;
foreach (explode("\n", (string)$log) as $l) {
    if (strpos($l, '| imap_open |') !== false &&
        strpos($l, '| BLOCK') !== false) {
        $hit = true;
    }
}
check('BLOCK line recorded for imap_open()', $hit);

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
