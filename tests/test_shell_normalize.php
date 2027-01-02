<?php
// tests/test_shell_normalize.php
//
// The shell-normalized rule pass (block_pattern + process functions)
// gained cold-path normalizations; this test pins them down plus the
// historic behaviour (quote stripping, ${IFS}, ANSI-C) as regression
// guards after the word-buffered rewrite:
//   1. wildcard globs in absolute path words expand against the
//      filesystem (/b?n/ec?o -> /bin/echo),
//   2. encoded payloads are decoded when the command chain contains a
//      decoder, so rules match the payload the shell would execute:
//      base64 (single and nested), base32, hex (xxd -r -p), gzip/zlib
//      blobs (base64 -d | gunzip; needs a build with zlib), reversed
//      text (rev) and payloads inside interpreter one-liners
//      (php -r, python -c, perl -e).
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

/* ---- chained / nested encodings ---- */

// 7. double base64: the decoded layer is itself a base64 token
$b64x2 = base64_encode($b64);
file_put_contents($rules_path, "exec\tphp-guard-b64-token\n");
guard_reload();
$cmd = 'echo ' . $b64x2 . '|base64 -d|base64 -d|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd); });
check('double base64 (base64 -d | base64 -d) is unwrapped to the payload and blocked',
      $t && $r === 'php-guard-b64-token');

// 8. hex piped through xxd -r -p
$hex = bin2hex('echo php-guard-hex-token');
file_put_contents($rules_path, "exec\tphp-guard-hex-token\n");
guard_reload();
$cmd = 'echo ' . $hex . '|xxd -r -p|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd); });
check('hex piped through xxd -r -p is decoded and blocked',
      $t && $r === 'php-guard-hex-token');

// 9. the same hex token WITHOUT a decoder is left alone
list($t, $r) = try_exec('', function () use ($hex) { exec('frob ' . $hex . ' 2>/dev/null'); });
check('hex-shaped word without xxd -r is left alone', !$t);

// 10. rev: the text the shell feeds to the next stage is reversed
file_put_contents($rules_path, "exec\t\\bphp-guard-rev-token\\b\n");
guard_reload();
$cmd = "echo '" . strrev('echo php-guard-rev-token') . "'|rev|sh";
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd); });
check('reversed text piped through rev is restored and blocked',
      $t && $r === '\\bphp-guard-rev-token\\b');

// 11. a command containing rev but no encoded payload is untouched
file_put_contents($rules_path, "exec\t\\bphp-guard-rev-token\\b\n");
guard_reload();
list($t, $r) = try_exec('', function () { exec('echo plain | rev'); });
check('rev without a matching payload does not block', !$t);

// 12. interpreters decoding in memory: php -r / python -c / perl -e.
//     The payload is a string literal INSIDE the inline code, so only
//     the embedded-run scan can see it.
$intr = array(
    array('php -r (eval(base64_decode("…")))',
          'php -r ' . escapeshellarg('eval(base64_decode("' . base64_encode('eval("echo php-guard-intr-token;");') . '"));'),
          'php-guard-intr-token'),
    array('python3 -c (exec(base64.b64decode(…)))',
          'python3 -c ' . escapeshellarg('import base64;exec(base64.b64decode("' . base64_encode('exec("echo php-guard-py-token")') . '"))'),
          'php-guard-py-token'),
    array('perl -e (eval decode_base64("…"))',
          'perl -MMIME::Base64 -e ' . escapeshellarg('eval decode_base64("' . base64_encode('exec("echo php-guard-perl-token")') . '")'),
          'php-guard-perl-token'),
);
foreach ($intr as $probe) {
    file_put_contents($rules_path, "exec\t" . $probe[2] . "\n");
    guard_reload();
    $cmd = $probe[1];
    list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd . ' 2>/dev/null'); });
    check('interpreter one-liner ' . $probe[0] . ' exposes the inline payload and blocks',
          $t && $r === $probe[2]);
}

// 13. a base64-shaped word inside an interpreter command without the
//     inline-code flag is NOT decoded (no context)
file_put_contents($rules_path, "exec\tphp-guard-b64-token\n");
guard_reload();
list($t, $r) = try_exec('', function () use ($b64) { exec('php -v ' . $b64 . ' 2>/dev/null'); });
check('interpreter without inline-code flag does not trigger the decode', !$t);

// 14. base64 -d | gunzip: the blob is compressed.  The gzip stream of
//     "echo php-guard-gzip-token\n" is constant (header mtime 0), so no
//     ext/zlib is needed to build the probe.  Only a build with zlib can
//     follow it; the phpinfo() row says which one this is.
$gzip_b64 = 'H4sIAAAAAAACA0tNzshXKMgo0E0vTSxK0U2vyizQLcnPTs3jAgCRA2W+GgAAAA==';
ob_start();
phpinfo(INFO_MODULES);
$info = (string)ob_get_clean();
$has_inflate = preg_match('/Payload inflate\s*=>\s*zlib/', $info) === 1;
file_put_contents($rules_path, "exec\tphp-guard-gzip-token\n");
guard_reload();
$cmd = 'echo ' . $gzip_b64 . '|base64 -d|gunzip|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd); });
if ($has_inflate) {
    check('base64 -d | gunzip: the gzip blob is inflated and the payload blocked',
          $t && $r === 'php-guard-gzip-token');
} else {
    echo "SKIP: built without zlib (phpinfo: Payload inflate => unavailable) - compressed payloads stay encoded\n";
    check('built without zlib: the compressed payload is not decoded (no false block)',
          !$t);
}

// 15. openssl as the base64 decoder (openssl enc -d -base64)
$zlib_b64 = 'eJxLTc7IVyjIKNBNL00sStGtyslM0i3Jz07N4wIAgqIJfg==';   // zlib stream of "echo php-guard-zlib-token\n"
file_put_contents($rules_path, "exec\tphp-guard-zlib-token\n");
guard_reload();
$cmd = 'echo ' . $zlib_b64 . '|openssl enc -d -base64|zcat|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd . ' 2>/dev/null'); });
if ($has_inflate) {
    check('openssl enc -d -base64 followed by zcat: decoded, inflated and blocked',
          $t && $r === 'php-guard-zlib-token');
} else {
    check('built without zlib: openssl + zcat payload is not decoded (no false block)',
          !$t);
}

// 16. base32 -d
$b32 = 'MVRWQ3ZAOBUHALLHOVQXEZBNMIZTELLUN5VWK3Q=';   // base32("echo php-guard-b32-token")
file_put_contents($rules_path, "exec\tphp-guard-b32-token\n");
guard_reload();
$cmd = 'echo ' . $b32 . '|base32 -d|sh';
list($t, $r) = try_exec('', function () use ($cmd) { exec($cmd . ' 2>/dev/null'); });
check('base32 -d payload is decoded and blocked',
      $t && $r === 'php-guard-b32-token');

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
