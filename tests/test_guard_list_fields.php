<?php
// Tests for header=, header.<Name>= and header blob matching.
// Runs child PHP processes so headers are present in the request record
// BEFORE guard's request-init snapshot, which is where the extension
// reads them.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<file this test writes>
//   -d guard.allow_runtime_reload=1
//   -d guard.policy_owner=<uid>
//   -d guard.policy_group=<gid>

if (!extension_loaded('guard')) {
    echo "SKIP: guard not loaded\n";
    exit(0);
}

// --- Child branch -----------------------------------------------------------
if (getenv('GUARD_HEADER_TEST_CHILD') === '1') {
    $expect = getenv('GUARD_HEADER_TEST_EXPECT');
    $blocked = false;
    try { exec('ls; id'); } catch (Throwable $e) { $blocked = true; }

    if ($expect === 'blocked') {
        echo $blocked ? "PASS: blocked\n" : "FAIL: expected blocked\n";
        exit($blocked ? 0 : 1);
    }
    echo !$blocked ? "PASS: allowed\n" : "FAIL: expected allowed\n";
    exit(!$blocked ? 0 : 1);
}

// --- Parent branch ----------------------------------------------------------
$ext_path = false;
$maps = @file_get_contents('/proc/self/maps');
if ($maps !== false && preg_match_all('~\s(/[^\s]+guard\.so)\s*$~m', $maps, $m)) {
    foreach ($m[1] as $p) { if (is_file($p)) { $ext_path = $p; break; } }
}
if ($ext_path === false) {
    echo "SKIP: cannot determine guard extension path\n";
    exit(0);
}

$rules_path = ini_get('guard.rules_file');
if (!$rules_path) {
    echo "FAIL: guard.rules_file not set\n";
    exit(1);
}

$php_bin = defined('PHP_BINARY') && PHP_BINARY ? PHP_BINARY : 'php';
$passed = 0; $failed = 0;
function check(string $d, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $d\n"; $passed++; }
    else     { echo "FAIL: $d\n"; $failed++; }
}

function run_child(string $rules, array $env, string $expect): array {
    global $ext_path, $rules_path, $php_bin;
    file_put_contents($rules_path, $rules);

    $argv = array(
        $php_bin,
        '-d', 'extension=' . $ext_path,
        '-d', 'guard.mode=block_pattern',
        '-d', 'guard.policy_owner=*',
        '-d', 'guard.policy_group=*',
        '-d', 'guard.rules_file=' . $rules_path,
        '-d', 'guard.allow_runtime_reload=1',
        '-d', 'guard.empty_rules_action=block',
        __FILE__,
    );
    $quoted = array();
    foreach ($argv as $a) { $quoted[] = escapeshellarg($a); }

    $env_prefix = 'GUARD_HEADER_TEST_CHILD=1 GUARD_HEADER_TEST_EXPECT='
        . escapeshellarg($expect) . ' ';
    foreach ($env as $k => $v) {
        $env_prefix .= $k . '=' . escapeshellarg($v) . ' ';
    }

    $cmd = $env_prefix . implode(' ', $quoted) . ' 2>&1';
    $out = array(); $rc = 0;
    exec($cmd, $out, $rc);
    return array($rc, implode("\n", $out));
}

// Headers must be present before PHP starts.  The guard reads them from
// the request record, which in CLI is populated from the environment
// variables PHP exposes as HTTP_* when running under a web SAPI.  Under
// the CLI SAPI, pass them via the environment and let the child script
// register them; the extension snapshots $_SERVER at request init.
//
// If your build snapshots headers at request init from the SAPI, the
// reliable way is to set them in the environment and read them in the
// child before any guard call.  The helper below does that.

function run_child_with_headers(string $rules, array $headers, string $expect): array {
    global $ext_path, $rules_path, $php_bin;
    file_put_contents($rules_path, $rules);

    // Build a tiny prelude that populates $_SERVER before guard runs.
    // The extension snapshots headers at request init, so in CLI we set
    // them via -d auto_prepend_file, which runs before the request body.
    $prelude = sys_get_temp_dir() . '/guard_hdr_prelude_' . getmypid() . '.php';
    $code = "<?php\n";
    foreach ($headers as $k => $v) {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $k));
        $code .= "\$_SERVER[" . var_export($key, true) . "] = "
               . var_export($v, true) . ";\n";
    }
    file_put_contents($prelude, $code);

    $argv = array(
        $php_bin,
        '-d', 'extension=' . $ext_path,
        '-d', 'auto_prepend_file=' . $prelude,
        '-d', 'guard.mode=block_pattern',
        '-d', 'guard.policy_owner=*',
        '-d', 'guard.policy_group=*',
        '-d', 'guard.rules_file=' . $rules_path,
        '-d', 'guard.allow_runtime_reload=1',
        '-d', 'guard.empty_rules_action=block',
        __FILE__,
    );
    $quoted = array();
    foreach ($argv as $a) { $quoted[] = escapeshellarg($a); }

    $cmd = 'GUARD_HEADER_TEST_CHILD=1 GUARD_HEADER_TEST_EXPECT='
        . escapeshellarg($expect) . ' '
        . implode(' ', $quoted) . ' 2>&1';
    $out = array(); $rc = 0;
    exec($cmd, $out, $rc);
    @unlink($prelude);
    return array($rc, implode("\n", $out));
}

// ---- Two named headers must both match ----

list($rc, $out) = run_child_with_headers(
    "exec\t(.*)(;|\\||&&)(.*)\theader.User-Agent=*curl*\theader.X-Requested-With=XMLHttpRequest\n",
    array('User-Agent' => 'curl/8.0', 'X-Requested-With' => 'XMLHttpRequest'),
    'blocked'
);
check('two named headers both matching blocks', $rc === 0);

list($rc, $out) = run_child_with_headers(
    "exec\t(.*)(;|\\||&&)(.*)\theader.User-Agent=*curl*\theader.X-Requested-With=XMLHttpRequest\n",
    array('User-Agent' => 'curl/8.0', 'X-Requested-With' => 'Fetch'),
    'allowed'
);
check('two named headers, only one matches does not block', $rc === 0);

// ---- Case-insensitive header name ----

list($rc, $out) = run_child_with_headers(
    "exec\t(.*)(;|\\||&&)(.*)\theader.x-forwarded-for=10.0.0.*\n",
    array('X-Forwarded-For' => '10.0.0.7'),
    'blocked'
);
check('header name is case insensitive', $rc === 0);

// ---- Whole header blob ----

list($rc, $out) = run_child_with_headers(
    "eval\t*\theader=*internal-proxy*\n",
    array('X-Proxy' => 'internal-proxy-01'),
    'blocked'
);
check('whole header blob match blocks', $rc === 0);

// ---- Quoted header value with space ----

list($rc, $out) = run_child_with_headers(
    "exec\t(.*)(;|\\||&&)(.*)\theader.User-Agent=\"*Mozilla*Windows*\"\n",
    array('User-Agent' => 'Mozilla/5.0 (Windows NT 10.0)'),
    'blocked'
);
check('quoted header value with space blocks', $rc === 0);

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);