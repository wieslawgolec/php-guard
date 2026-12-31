<?php
// tests/test_shell_normalize.php
//
// The shell-normalized rule pass (block_pattern + process functions)
// gained two cold-path normalizations; this test pins them down plus the
// historic behaviour (quote stripping, ${IFS}, ANSI-C) as regression
// guards after the word-buffered rewrite:
//   1. wildcard globs in absolute path words expand against the
//      filesystem (/b?n/ec?o -> /bin/echo),
//   2. inline base64 tokens are decoded when the command pipes through
//      base64 -d, so rules see the payload the shell would execute.
//
// Every payload here is harmless when NOT blocked (echo/cat /dev/null):
// the test only asserts the block verdicts.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<file this test writes>
//   -d guard.allow_runtime_reload=1
//   -d guard.log_file=<test-owned log path>
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>

if (!extension_loaded('guard')) {
    echo "SKIP: guard not loaded\n";
    exit(0);
}

$rules_path = ini_get('guard.rules_file');
if (!$rules_path) {
    echo "FAIL: guard.rules_file not set\n";
    exit(1);
}

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

function try_exec(string $label, callable $fn) {
    $thrown = false;
    $rule   = '';
    try { $fn(); }
    catch (Throwable $e) {
        $thrown = true;
        if (preg_match("/blocked by rule '([^']*)'/", $e->getMessage(), $m)) {
            $rule = $m[1];
        }
    }
    return array($thrown, $rule);
}

/* ---- rules: one per probe, reloaded between probes ---- */

// 1. glob expansion: /b?n/ec?o expands to /bin/echo
file_put_contents($rules_path, "exec\t\\becho\\b\n");
guard_reload();
list($t, $r) = try_exec('', function () { exec('/b?n/ec?o glob-probe'); });
check('glob /b?n/ec?o is expanded to /bin/echo and blocked',
      $t && $r === '\\becho\\b');

// 2. glob with no filesystem match keeps the literal (and does not
//    match an unrelated rule): the call goes through, harmlessly.
file_put_contents($rules_path, "exec\t\\becho\\b\n");
guard_reload();
list($t, $r) = try_exec('', function () { exec('/no/such/dir/g?ard/x 2>/dev/null'); });
check('glob without a filesystem match is not expanded (no crash, no block)',
      !$t);

// 3. multiple matches expand to the space-joined list
$gwork = sys_get_temp_dir() . '/guard-glob-a-' . getmypid();
$gwork2 = sys_get_temp_dir() . '/guard-glob-b-' . getmypid();
@mkdir($gwork, 0755, true);
@mkdir($gwork2, 0755, true);
file_put_contents($gwork . '/probe', 'x');
file_put_contents($gwork2 . '/probe', 'x');
file_put_contents($rules_path,
                  "exec\tguard-glob-a-" . getmypid() . "\n");
guard_reload();
$pat = sys_get_temp_dir() . '/guard-glob-?-' . getmypid() . '/probe';
list($t, $r) = try_exec('', function () use ($pat) { exec('cat ' . $pat . ' 2>/dev/null'); });
check('multi-match glob expands to the joined alternatives and blocks',
      $t && strpos($r, 'guard-glob-a-') !== false);
@unlink($gwork . '/probe');
@unlink($gwork2 . '/probe');
@rmdir($gwork);
@rmdir($gwork2);

// 4. base64 payload: echo <b64>|base64 -d|sh decodes to a command that
//    the rule matches.
$b64 = base64_encode('echo php-guard-b64-token');
file_put_contents($rules_path, "exec\tphp-guard-b64-token\n");
guard_reload();
$cmd = 'echo ' . $b64 . '|base64 -d|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd); });
check('inline base64 piped through base64 -d is decoded and the payload rule blocks',
      $t && $r === 'php-guard-b64-token');

// 5. base64-shaped token WITHOUT a decoder in the command is not decoded
file_put_contents($rules_path, "exec\tphp-guard-b64-token\n");
guard_reload();
list($t, $r) = try_exec('', function () use ($b64) { exec('frob ' . $b64 . ' 2>/dev/null'); });
check('base64-shaped word without a base64 -d decoder is left alone',
      !$t);

// 6. regression guards for the pre-existing normalizations
file_put_contents($rules_path, "exec\t\\bcat\\b\n");
guard_reload();
list($t, $r) = try_exec('', function () { exec("c'a't /dev/null"); });
check('quote stripping still works (c\'\'at)',
      $t && $r === '\\bcat\\b');

list($t, $r) = try_exec('', function () { exec("cat\${IFS}/dev/null"); });
check('${IFS} expansion still works',
      $t && $r === '\\bcat\\b');

list($t, $r) = try_exec('', function () { exec("\$'c\\x61t' /dev/null"); });
check('ANSI-C $\'...\' decoding still works',
      $t && $r === '\\bcat\\b');

list($t, $r) = try_exec('', function () { exec("cat /dev/null"); });
check('plain args still match directly',
      $t && $r === '\\bcat\\b');

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
