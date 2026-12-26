<?php
// Verifies extended guard_list matching: file=, backtrace_file=, header=,
// header.<Name>=, glob * wildcards, quoted fields with spaces, and the
// rule that a field not written is not checked.
//
// Header cases run through the built-in PHP web server (php -S) so headers
// are present in the request record BEFORE the guard's request-init
// snapshot. this script is both the parent and the served endpoint.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<file this test writes>
//   -d guard.whitelist_file=<file this test writes>
//   -d guard.allow_runtime_reload=1
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>
//   -d guard.empty_rules_action=block

// ---------------------------------------------------------------------
// Child branch: served by php -S.  Guard has already snapshotted headers.
// ---------------------------------------------------------------------

if (isset($_SERVER['REQUEST_METHOD'])) {
    if (isset($_GET['reload']) && function_exists('guard_reload')) {
        guard_reload();
    }
    $fn = isset($_GET['fn']) ? $_GET['fn'] : 'exec';
    $blocked = false;
    try {
        if ($fn === 'eval') {
            eval('1;');
        } else {
            exec('ls; id');
        }
    } catch (Throwable $e) {
        $blocked = true;
    }
    header('Content-Type: text/plain');
    echo $blocked ? "BLOCKED\n" : "ALLOWED\n";
    exit(0);
}

// ---------------------------------------------------------------------
// Parent branch
// ---------------------------------------------------------------------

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

$ext_path = false;
$maps = @file_get_contents('/proc/self/maps');
if ($maps !== false && preg_match_all('~\s(/[^\s]+guard\.so)\s*$~m', $maps, $m)) {
    foreach ($m[1] as $p) { if (is_file($p)) { $ext_path = $p; break; } }
}
if ($ext_path === false) {
    echo "SKIP: cannot determine guard extension path\n";
    exit(0);
}

$php_bin = defined('PHP_BINARY') && PHP_BINARY ? PHP_BINARY : 'php';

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

// ---------------------------------------------------------------------
// In-process cases: no header conditions, so no HTTP needed
// ---------------------------------------------------------------------

$self = __FILE__;
$base = basename(__FILE__);

use_list("exec\t(.*)(;|\\||&&)(.*)\n");
check('old two-token rule still blocks',
    is_blocked(function() { exec('ls; id'); }));
check('old two-token rule still allows clean call',
    !is_blocked(function() { exec('echo ok'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=$self\n");
check('file= rule blocks matching file',
    is_blocked(function() { exec('ls; id'); }));
check('file= rule ignores headers (no header condition written)',
    is_blocked(function() { exec('ls; id'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=/nonexistent/path/*\n");
check('file= rule does not match other file',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\theader=*\tfile=$self\n");
check('header=* is a no-op',
    is_blocked(function() { exec('ls; id'); }));

use_list("exec\t(.*)(;|\\||&&)(.*)\tfile=*$base*\n");
check('star inside value matches across slash',
    is_blocked(function() { exec('ls; id'); }));

use_list("exec\t\"(.*)(&& |\\|\\| |;)(.*)\"\tfile=$self\n");
check('quoted regex with spaces and semicolon parses and blocks',
    is_blocked(function() { exec('ls && id'); }));

use_list(
    "exec\t(.*)(;|\\||&&)(.*)\n",
    "exec\t*\tfile=$self\n"
);
check('whitelist with file= overrides block for that path',
    !is_blocked(function() { exec('echo ok; echo fine'); }));

use_list("*\t*\tfile=$self\n");
check('function * and args * with file= blocks',
    is_blocked(function() { exec('ls; id'); }));

// ---- Unknown field name is reported at load time ----

file_put_contents($rules_path, "exec\t(.*)\tfiel=/var/www/upload/*\n");
file_put_contents($whitelist_path, "");
$warn = '';
set_error_handler(function ($no, $str) use (&$warn) {
    $warn = $str;
    return true;
});
guard_reload();
restore_error_handler();
check('unknown field name is reported at load time',
    stripos($warn, "unknown field 'fiel'") !== false);

// The bad rule left zero loaded rules.  With empty_rules_action=block
// the (no_rules) fallback would then block proc_open() below.  Restore a
// valid, non-matching rules file so the HTTP server can be started.
use_list("exec\t^never-matches$\n");

// ---- Backtrace file (in-process) ----

if ((int) ini_get('guard.backtrace') === 1) {
    use_list("exec\t*\tbacktrace_file=*$base*\n");
    check('backtrace_file condition blocks',
        is_blocked(function() { exec('ls; id'); }));
    use_list("exec\t^never-matches$\n");
} else {
    echo "SKIP: guard.backtrace is not enabled\n";
}

// ---------------------------------------------------------------------
// HTTP cases: headers must be in the request record before request init
// ---------------------------------------------------------------------

$sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$sock) {
    echo "SKIP: cannot allocate local port ($errstr)\n";
    goto summary;
}
$name = stream_socket_get_name($sock, false);
fclose($sock);
$port = (int)substr($name, strrpos($name, ':') + 1);

$descriptors = array(
    0 => array('pipe', 'r'),
    1 => array('pipe', 'w'),
    2 => array('pipe', 'w'),
);

// proc_open() takes an argv array only on PHP 7.4+.  Build a quoted
// string command so this works on 7.0 through 8.x.
$cmd_argv = array(
    $php_bin,
    '-d', 'extension=' . $ext_path,
    '-d', 'guard.mode=block_pattern',
    '-d', 'guard.policy_owner=*',
    '-d', 'guard.policy_group=*',
    '-d', 'guard.rules_file=' . $rules_path,
    '-d', 'guard.allow_runtime_reload=1',
    '-d', 'guard.empty_rules_action=block',
    '-S', '127.0.0.1:' . $port,
    '-t', __DIR__,
);
$cmd_str = '';
foreach ($cmd_argv as $a) {
    $cmd_str .= escapeshellarg($a) . ' ';
}

$proc = false;
try {
    $proc = proc_open($cmd_str, $descriptors, $pipes);
} catch (Throwable $e) {
    echo "SKIP: proc_open blocked or failed: " . $e->getMessage() . "\n";
    goto summary;
}
if (!is_resource($proc)) {
    echo "SKIP: cannot start built-in server\n";
    goto summary;
}

$ready = false;
for ($i = 0; $i < 50; $i++) {
    usleep(100000);
    $c = @fsockopen('127.0.0.1', $port, $e1, $e2, 0.2);
    if ($c) { fclose($c); $ready = true; break; }
}
if (!$ready) {
    proc_terminate($proc);
    echo "SKIP: built-in server did not start\n";
    goto summary;
}

function http_probe(int $port, array $headers, string $query = ''): string {
    $hdr = '';
    foreach ($headers as $k => $v) {
        $hdr .= $k . ': ' . $v . "\r\n";
    }
    $ctx = stream_context_create(array(
        'http' => array(
            'method'        => 'GET',
            'header'        => $hdr,
            'timeout'       => 5,
            'ignore_errors' => true,
        ),
    ));
    $url = "http://127.0.0.1:$port/" . basename(__FILE__) . $query;
    $body = @file_get_contents($url, false, $ctx);
    return $body === false ? '' : trim($body);
}

function use_list_http(string $rules): void {
    global $rules_path;
    file_put_contents($rules_path, $rules);
}

use_list_http(
    "exec\t(.*)(;|\\||&&)(.*)\theader.User-Agent=*curl*\theader.X-Requested-With=XMLHttpRequest\n"
);
$body = http_probe($port, array(
    'User-Agent'       => 'curl/8.0',
    'X-Requested-With' => 'XMLHttpRequest',
), '?reload=1&fn=exec');
check('two named headers both matching blocks', $body === 'BLOCKED');

$body = http_probe($port, array(
    'User-Agent'       => 'curl/8.0',
    'X-Requested-With' => 'Fetch',
), '?reload=1&fn=exec');
check('two named headers, only one matches does not block', $body === 'ALLOWED');

use_list_http("exec\t(.*)(;|\\||&&)(.*)\theader.x-forwarded-for=10.0.0.*\n");
$body = http_probe($port, array('X-Forwarded-For' => '10.0.0.7'), '?reload=1&fn=exec');
check('header name is case insensitive', $body === 'BLOCKED');

use_list_http("eval\t*\theader=*internal-proxy*\n");
$body = http_probe($port, array('X-Proxy' => 'internal-proxy-01'), '?reload=1&fn=eval');
check('whole header blob match blocks', $body === 'BLOCKED');

use_list_http(
    "exec\t(.*)(;|\\||&&)(.*)\theader.User-Agent=\"*Mozilla*Windows*\"\n"
);
$body = http_probe($port, array(
    'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0)',
), '?reload=1&fn=exec');
check('quoted header value with space blocks', $body === 'BLOCKED');

use_list_http("exec\t(.*)(;|\\||&&)(.*)\theader.X-Custom-Guard-Token=secret\n");
$body = http_probe($port, array(), '?reload=1&fn=exec');
check('missing named header does not block', $body === 'ALLOWED');

proc_terminate($proc);
foreach ($pipes as $p) { @fclose($p); }
proc_close($proc);

summary:
echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);