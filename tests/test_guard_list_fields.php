<?php
// Verifies extended guard_list matching: file=, backtrace_file=, header=,
// header.<Name>=, glob * wildcards, quoted fields with spaces, and the
// rule that a field not written is not checked (so file= alone needs no
// header=* filler).
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<file this test writes>
//   -d guard.whitelist_file=<file this test writes>
//   -d guard.allow_runtime_reload=1
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>
//   -d guard.empty_rules_action=block

if (!extension_loaded('guard')) {
    echo "SKIP: guard not loaded\n";
    exit(0);
}

$rules_path     = ini_get('guard.rules_file');
$whitelist_path = ini_get('guard.whitelist_file');
if (!$rules_path || !$whitelist_path) {
    echo "FAIL: guard.rules_file or guard.whitelist_file not set\n";
    exit(1);
}

$passed = 0;
$failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

function is_blocked(callable $fn) {
    ob_start();
    $blocked = false;
    try { $fn(); }
    catch (Throwable $e) { $blocked = true; }
    ob_end_clean();
    return $blocked;
}

function use_list(string $rules, string $whitelist = "") {
    global $rules_path, $whitelist_path;
    file_put_contents($rules_path, $rules);
    file_put_contents($whitelist_path, $whitelist);
    guard_reload();
}

$self = __FILE__;
$base = basename(__FILE__);

// ---- Backward compatibility: old two-token rules still work ----

use_list("exec\t(.*)(;|\\||&&)(.*)\n");

check('old two-token rule still blocks',
    is_blocked(function() { exec('ls; id'); }));

check('old two-token rule still allows clean call',
    !is_blocked(function() { exec('echo ok'); }));

// ---- file= only, no header condition ----

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=$self\n");

check('file= rule blocks matching file',
    is_blocked(function() { exec('ls; id'); }));

check('file= rule ignores headers (no header condition written)',
    is_blocked(function() { exec('ls; id'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=/nonexistent/path/*\n");

check('file= rule does not match other file',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

// ---- header=* is a tolerated no-op ----

use_list("exec\t(.*)(;|\\||&&)(.*)\theader=*\tfile=$self\n");

check('header=* is a no-op',
    is_blocked(function() { exec('ls; id'); }));

// ---- Named header conditions ----

use_list(
    "exec\t(.*)(;|\\||&&)(.*)\t" .
    "header.User-Agent=*curl*\t" .
    "header.X-Requested-With=XMLHttpRequest\n"
);

$_SERVER['HTTP_USER_AGENT'] = 'curl/8.0';
$_SERVER['HTTP_X_REQUESTED_WITH'] = 'XMLHttpRequest';
check('two named headers both matching blocks',
    is_blocked(function() { exec('ls; id'); }));

$_SERVER['HTTP_X_REQUESTED_WITH'] = 'Fetch';
check('two named headers, only one matches does not block',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\theader.X-Custom-Guard-Token=secret\n");
unset($_SERVER['HTTP_X_CUSTOM_GUARD_TOKEN']);
check('missing named header does not block',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\theader.x-forwarded-for=10.0.0.*\n");
$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.7';
check('header name is case insensitive',
    is_blocked(function() { exec('ls; id'); }));

// ---- Whole header blob ----

use_list("eval\t*\theader=*internal-proxy*\n");
$_SERVER['HTTP_X_PROXY'] = 'internal-proxy-01';
check('whole header blob match blocks',
    is_blocked(function() { eval('1;'); }));

// ---- Wildcard inside a value matches across / ----

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=*$base*\n");
check('star inside value matches across slash',
    is_blocked(function() { exec('ls; id'); }));

// ---- Quoted fields with spaces and shell metacharacters ----

use_list("exec\t\"(.*)(&& |\\|\\| |;)(.*)\"\tfile=$self\n");
check('quoted regex with spaces and semicolon parses and blocks',
    is_blocked(function() { exec('ls && id'); }));

use_list(
    "exec\t(.*)(;|\\||&&)(.*)\t" .
    "header.User-Agent=\"*Mozilla*Windows*\"\n"
);
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0)';
check('quoted header value with space blocks',
    is_blocked(function() { exec('ls; id'); }));

// ---- Whitelist precedence ----

use_list(
    "exec\t(.*)(;|\\||&&)(.*)\n",
    "exec\t*\tfile=$self\n"
);
check('whitelist with file= overrides block for that path',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

// ---- Function * and args * ----

use_list("*\t*\tfile=$self\n");
check('function * and args * with file= blocks',
    is_blocked(function() { exec('ls; id'); }));

// ---- Unknown field name is a load error ----

file_put_contents($rules_path, "exec\t(.*)\tfiel=/var/www/upload/*\n");
file_put_contents($whitelist_path, "");
$load_error = false;
try { guard_reload(); } catch (Throwable $e) { $load_error = true; }
check('unknown field name is rejected at load time', $load_error);

// ---- Backtrace file ----

if ((int) ini_get('guard.backtrace') === 1) {
    use_list("exec\t*\tbacktrace_file=*$base*\n");
    check('backtrace_file condition blocks',
        is_blocked(function() { exec('ls; id'); }));
} else {
    echo "SKIP: guard.backtrace is not enabled\n";
}

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);