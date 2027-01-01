<?php
// tests/test_log_format_json.php
//
// guard.log_format=json: every guard log line is one JSON object with
// the same fields the text format carries, typed; absent request fields
// are null; the text format (default) keeps its historic byte layout.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.log_format=json
//   -d guard.rules_file=<file this test writes>
//   -d guard.whitelist_file=<file this test writes>
//   -d guard.allow_runtime_reload=1
//   -d guard.log_file=<test-owned log path>
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>

if (!extension_loaded('guard')) {
    echo "SKIP: guard not loaded\n";
    exit(0);
}

/* The test parses the JSON lines with ext/json.  The extension's JSON
 * writer is C-side and needs nothing, but some minimal PHP builds
 * (e.g. --disable-all source builds without ext/json) cannot run the
 * assertions — skip rather than fail there. */
if (!function_exists('json_decode')) {
    echo "SKIP: ext/json not available (assertions need json_decode)\n";
    exit(0);
}

$rules_path     = ini_get('guard.rules_file');
$whitelist_path = ini_get('guard.whitelist_file');
$log_path       = ini_get('guard.log_file');

file_put_contents($rules_path, "exec\t\\bcat\\b\n");
file_put_contents($whitelist_path, "");
@unlink($log_path);
guard_reload();

$_SERVER['HTTP_HOST']       = "example.com";
$_SERVER['REQUEST_URI']     = "/x?y=1";
$_SERVER['HTTP_USER_AGENT'] = "test-agent \"quoted\" \\backslash";
$_SERVER['REMOTE_ADDR']     = "127.0.0.1";
$_SERVER['REQUEST_METHOD']  = "GET";

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

/* 1. blocked call -> one JSON line with the expected typed fields */
$thrown = false;
try { exec("cat /etc/passwd"); } catch (Throwable $e) { $thrown = true; }
check('exec matched by rule was blocked', $thrown);

$log = @file_get_contents($log_path);
if ($log === false || $log === '') {
    echo "FAIL: log file not written\n";
    exit(1);
}

$lines = array_values(array_filter(explode("\n", $log), 'strlen'));
$block = null;
foreach ($lines as $ln) {
    $d = json_decode($ln, true);
    if (is_array($d) && ($d['action'] ?? '') === 'BLOCK') { $block = $d; break; }
}
check('a BLOCK line parses as a JSON object', is_array($block));

if (is_array($block)) {
    check('func field',        $block['func']   === 'exec');
    check('args field',        $block['args']   === 'cat /etc/passwd');
    check('action field',      $block['action'] === 'BLOCK');
    check('rule field',        $block['rule']   === '\\bcat\\b');
    check('ip field',          $block['ip']     === '127.0.0.1');
    check('host field',        $block['host']   === 'example.com');
    check('uri field',         $block['uri']    === '/x?y=1');
    check('method field',      $block['method'] === 'GET');
    check('pid is a number',   is_int($block['pid']));
    check('line is a number',  is_int($block['line']));
    check('ts is ISO-8601 UTC', preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/',
                                           $block['ts']) === 1);
    check('request_id present', strlen($block['request_id'] ?? '') > 8);
    /* JSON string escaping of the user agent with quotes/backslash */
    check('user_agent escaping', $block['user_agent'] === 'test-agent "quoted" \\backslash');
}

/* 2. every written line must be valid JSON (the LOG lines too) */
$all_json = true;
foreach ($lines as $ln) {
    if (json_decode($ln, true) === null) { $all_json = false; break; }
}
check('every log line is valid JSON', $all_json && count($lines) >= 1);

/* 3. CLI context: absent request fields are null, not "-" */
$allow_line = null;
foreach ($lines as $ln) {
    $d = json_decode($ln, true);
    if (is_array($d) && ($d['action'] ?? '') === 'LOG'
        && ($d['func'] ?? '') === 'eval') { $allow_line = $d; break; }
}
if ($allow_line !== null) {
    check('absent referer is null in JSON', $allow_line['referer'] === null);
    check('absent backtrace is null in JSON', $allow_line['backtrace'] === null);
} else {
    echo "SKIP: no eval LOG line found for null-field checks\n";
}

/* 4. putenv(): the redacted copy reaches the JSON "args" field intact.
 *    Regression: the redacted copy was released before the line was
 *    built, so the field carried freed heap bytes instead. */
putenv('API_TOKEN=abcdefghijklmnopqrstuvwxyz012345');
$log = (string)@file_get_contents($log_path);
$pv = null;
foreach (array_values(array_filter(explode("\n", $log), 'strlen')) as $ln) {
    $d = json_decode($ln, true);
    if (is_array($d) && ($d['func'] ?? '') === 'putenv') { $pv = $d; break; }
}
check('putenv LOG line parses as JSON', is_array($pv));
if (is_array($pv)) {
    check('putenv: JSON args field carries the redacted value',
          $pv['args'] === 'API_TOKEN=[a-z0-9]{32}');
    check('putenv: the secret value never appears in the log',
          strpos($log, 'abcdefghijklmnopqrstuvwxyz012345') === false);
}

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
