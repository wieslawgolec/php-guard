<?php
// tests/test_reload_interval.php
//
// guard.reload_interval (seconds; default 0 = check the rules/whitelist
// mtime on EVERY request).  With an interval set, each worker performs
// the stat()-based reload check at most once per interval, so a request
// that triggers no hooked function runs an RINIT without any guard
// syscall.  The trade-off is latency: a rules change becomes active
// within the interval instead of at the next request.  The explicit
// guard_reload() is never delayed.
//
// The throttle is only observable across several requests of ONE
// process (an FPM worker; here: the built-in server), so every scenario
// drives a `php -S` child the way test_policy_mode_reset.php does.
//
// The parent must be run with the guard extension loaded and WITHOUT
// -d guard.reload_interval (it verifies the default).  It runs in
// guard.mode=log — it only locates guard.so and spawns the children,
// every scenario drives its own `php -S` child in block_pattern:
//   php -d extension=guard.so -d guard.mode=log tests/test_reload_interval.php

$php_bin = PHP_BINARY;
$ext_path = false;

// Find the loaded guard.so via /proc/self/maps (PHP 7.0+ compatible).
$maps = @file_get_contents('/proc/self/maps');
if ($maps !== false &&
    preg_match_all('~\s(/[^\s]+guard\.so)\s*$~m', $maps, $m)) {
    $ext_path = $m[1][0];
}
if ($ext_path === false || !file_exists($ext_path)) {
    fwrite(STDERR, "test: cannot locate loaded guard.so\n");
    exit(2);
}

$passed = 0; $failed = 0;
function check($desc, $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

check('guard.reload_interval defaults to 0 (mtime check on every request)',
      ini_get('guard.reload_interval') === '0');

$uid = getmyuid();
$gid = getmygid();
$root = sys_get_temp_dir() . '/guard-reload-interval-' . getmypid() . '-' . mt_rand(1000, 9999);
$docroot = $root . '/docroot';
$rules   = $root . '/rules.txt';
@mkdir($docroot, 0755, true);

// One hit script: a hooked call that is allowed until the marker rule
// is loaded, blocked afterwards.
file_put_contents($docroot . '/hit.php',
    "<?php try { exec('true reload-interval-marker'); echo 'ALLOWED'; }\n" .
    "catch (Throwable \$e) { echo 'BLOCKED'; }\n");

/* PHP < 7.4: proc_open() requires a string command (the argv-array form
 * is 7.4+).  Quote every argument and join — works on 7.0 through 8.x. */
function server_argv($php_bin, $ext_path, $rules, $log, $port, $interval) {
    global $uid, $gid, $docroot;
    return array(
        $php_bin,
        '-d', 'extension=' . $ext_path,
        '-d', 'guard.mode=block_pattern',
        '-d', 'guard.rules_file=' . $rules,
        '-d', 'guard.whitelist_file=',
        '-d', 'guard.policy_dir=',
        '-d', 'guard.policy_owner=' . $uid,
        '-d', 'guard.policy_group=' . $gid,
        '-d', 'guard.log_file=' . $log,
        '-d', 'guard.reload_interval=' . $interval,
        '-S', '127.0.0.1:' . $port,
        '-t', $docroot,
    );
}

/* Start a built-in server with the given rules content and interval.
 * Returns array($proc, $port) or exits the test. */
function start_server($rules_content, $interval, $tag) {
    global $root, $php_bin, $ext_path;
    $rules = $root . '/rules-' . $tag . '.txt';
    file_put_contents($rules, $rules_content);

    // Pick a free TCP port via a transient listener.
    $srv = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if ($srv === false) {
        fwrite(STDERR, "test: cannot open transient socket: $errstr\n");
        exit(2);
    }
    $name = stream_socket_get_name($srv, false);
    $port = (int)substr($name, strrpos($name, ':') + 1);
    fclose($srv);

    $argv = server_argv($php_bin, $ext_path, $rules,
                        $root . '/guard-' . $tag . '.log', $port, $interval);
    $cmd = '';
    foreach ($argv as $a) { $cmd .= escapeshellarg($a) . ' '; }
    $spec = array(1 => array('file', $root . '/server-' . $tag . '.out', 'w'),
                  2 => array('file', $root . '/server-' . $tag . '.err', 'w'));
    $proc = proc_open($cmd, $spec, $pipes);
    if (!is_resource($proc)) {
        fwrite(STDERR, "test: cannot spawn built-in server\n");
        exit(2);
    }
    // Wait for the server to accept connections (up to ~5 s).
    for ($i = 0; $i < 50; $i++) {
        usleep(100000);
        $c = @stream_socket_client('tcp://127.0.0.1:' . $port, $e, $s, 0.5);
        if (is_resource($c)) { fclose($c); break; }
    }
    return array($proc, $port, $rules);
}

function hit($port) {
    return @(string)file_get_contents('http://127.0.0.1:' . $port . '/hit.php');
}

function stop_server($proc) {
    if (is_resource($proc)) {
        proc_terminate($proc);
        proc_close($proc);
    }
}

/* ------------------------------------------------------------------ */
/* 1. guard.reload_interval=4: a rules change is NOT seen before the   */
/*    interval has elapsed, and IS seen afterwards.                    */
/* ------------------------------------------------------------------ */
list($proc, $port, $rules) = start_server("exec\t^never-matches$\n", 4, 'i4');
check('interval: server up, request with the non-matching rule is allowed',
      hit($port) === 'ALLOWED');

sleep(1);                                   /* mtime resolution on coarse filesystems */
file_put_contents($rules, "exec\t^never-matches$\nexec\treload-interval-marker\n");
check('interval: the rules change is NOT picked up before the interval elapsed (no stat())',
      hit($port) === 'ALLOWED');

sleep(5);                                   /* > guard.reload_interval */
check('interval: the rules change IS picked up once the interval elapsed',
      hit($port) === 'BLOCKED');
stop_server($proc);

/* ------------------------------------------------------------------ */
/* 2. Default (guard.reload_interval=0): the change is seen by the     */
/*    very next request — the historic behaviour.                      */
/* ------------------------------------------------------------------ */
list($proc, $port, $rules) = start_server("exec\t^never-matches$\n", 0, 'i0');
check('default: request with the non-matching rule is allowed',
      hit($port) === 'ALLOWED');

sleep(1);
file_put_contents($rules, "exec\t^never-matches$\nexec\treload-interval-marker\n");
check('default: the rules change is picked up by the very next request',
      hit($port) === 'BLOCKED');
stop_server($proc);

/* ------------------------------------------------------------------ */
/* 3. guard_reload() is explicit and never delayed: a CLI child with a */
/*    huge interval reloads on demand.                                 */
/* ------------------------------------------------------------------ */
$cli_rules = $root . '/rules-cli.txt';
file_put_contents($cli_rules, "exec\t^never-matches$\n");
$script = $root . '/cli.php';
file_put_contents($script,
    "<?php\n" .
    "\$rules = getenv('RL_RULES');\n" .
    "file_put_contents(\$rules, \"exec\\treload-interval-marker\\n\");\n" .
    "\$before = 'ALLOWED';\n" .
    "try { exec('true reload-interval-marker'); } catch (Throwable \$e) { \$before = 'BLOCKED'; }\n" .
    "guard_reload();\n" .
    "\$after = 'ALLOWED';\n" .
    "try { exec('true reload-interval-marker'); } catch (Throwable \$e) { \$after = 'BLOCKED'; }\n" .
    "echo 'before=', \$before, ' after=', \$after, \"\\n\";\n");
$argv = array(
    $php_bin,
    '-d', 'extension=' . $ext_path,
    '-d', 'guard.mode=block_pattern',
    '-d', 'guard.rules_file=' . $cli_rules,
    '-d', 'guard.whitelist_file=',
    '-d', 'guard.policy_dir=',
    '-d', 'guard.policy_owner=' . $uid,
    '-d', 'guard.policy_group=' . $gid,
    '-d', 'guard.log_file=' . $root . '/guard-cli.log',
    '-d', 'guard.reload_interval=3600',
    '-d', 'guard.allow_runtime_reload=1',
    $script,
);
$cmd = 'RL_RULES=' . escapeshellarg($cli_rules) . ' ';
foreach ($argv as $a) { $cmd .= escapeshellarg($a) . ' '; }
$spec = array(1 => array('pipe', 'w'), 2 => array('file', $root . '/cli.err', 'w'));
$proc = proc_open($cmd, $spec, $pipes);
$out = is_resource($proc) ? (string)stream_get_contents($pipes[1]) : '';
if (is_resource($proc)) { proc_close($proc); }
check('guard_reload() applies a rules change immediately despite a 3600 s interval',
      strpos($out, 'before=ALLOWED after=BLOCKED') !== false);
if (strpos($out, 'before=ALLOWED after=BLOCKED') === false) {
    echo "  child output: " . trim($out) . "\n";
    echo "  child stderr: " . trim((string)@file_get_contents($root . '/cli.err')) . "\n";
}

cleanup();

function cleanup() {
    global $root;
    foreach (glob($root . '/*') as $f) {
        if (is_dir($f)) {
            foreach (glob($f . '/*') as $g) { @unlink($g); }
            @rmdir($f);
        } else {
            @unlink($f);
        }
    }
    @rmdir($root);
}

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
