<?php
// tests/test_log_buffer.php
//
// guard.log_buffer (opt-in; default 0 = every line is written as it is
// produced).  With guard.log_buffer=1 LOG lines are appended to a
// request-scoped buffer and reach the file in one batch: at request end,
// when the buffer exceeds guard.log_buffer_size, or right before the next
// synchronous (BLOCK) line.  BLOCK / ALLOW lines are never buffered.
//
// The buffered behaviour is only observable from OUTSIDE the buffering
// process (inside it, the lines do not exist until RSHUTDOWN), so every
// buffered scenario runs in a child PHP process that pauses mid-request on
// a marker file until the parent has inspected the log, then finishes.
//
// Section 6 covers the pcntl_fork() interaction: a child forked mid-request
// inherits a copy of the parent's buffer and must drop it, so the pre-fork
// LOG rows are written once (by the parent), not once per process.
//
// The parent must be run WITHOUT -d guard.log_buffer (it verifies the
// default), e.g.:
//   php -d extension=guard.so -d guard.mode=log -d guard.rules_file= \
//       -d guard.log_file=<temp> tests/test_log_buffer.php

$log_path = ini_get('guard.log_file');
if ($log_path === '' || $log_path === false) {
    fwrite(STDERR, "test: guard.log_file not set\n");
    exit(2);
}

// Locate the loaded guard.so (PHP 7.0+ compatible) for the children.
$php_bin  = PHP_BINARY;
$ext_path = false;
$maps = @file_get_contents('/proc/self/maps');
if ($maps !== false &&
    preg_match_all('~\s(/[^\s]+guard\.so)\s*$~m', $maps, $m)) {
    $ext_path = $m[1][0];
}
if ($ext_path === false || !file_exists($ext_path)) {
    fwrite(STDERR, "test: cannot locate loaded guard.so\n");
    exit(2);
}

$uid  = getmyuid();
$gid  = getmygid();
$root = sys_get_temp_dir() . '/guard-logbuf-' . getmypid() . '-' . mt_rand(1000, 9999);
if (!@mkdir($root, 0755, true)) {
    fwrite(STDERR, "test: cannot create temp dir\n");
    exit(2);
}

$passed = 0; $failed = 0;
function check($desc, $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}
/* Number of log lines containing $needle. */
function lines_with($content, $needle) {
    $n = 0;
    foreach (explode("\n", (string)$content) as $l) {
        if (strpos($l, $needle) !== false) { $n++; }
    }
    return $n;
}
/* request_id field (3rd pipe field) of the first line containing $needle. */
function request_id_of($content, $needle) {
    foreach (explode("\n", (string)$content) as $l) {
        if (strpos($l, $needle) !== false) {
            $parts = explode(' | ', $l);
            return count($parts) >= 3 ? $parts[2] : null;
        }
    }
    return null;
}
function wait_for_file($path, $timeout = 10.0) {
    $t = microtime(true);
    while (microtime(true) - $t < $timeout) {
        if (file_exists($path)) { return true; }
        usleep(50000);
    }
    return false;
}
/* Run $script in a fresh PHP with the extension.  $ini are -d settings,
 * $env is passed as shell-variable assignments on the command line (the
 * child inherits them).  Returns the proc_open resource or false. */
function spawn_child($php_bin, $ext_path, $ini, $env, $script, $tag) {
    global $root;
    $argv = array($php_bin, '-d', 'extension=' . $ext_path);
    /* PHP < 7.4: proc_open() needs a command string, not an argv array. */
    foreach ($ini as $k => $v) { $argv[] = '-d'; $argv[] = $k . '=' . $v; }
    $argv[] = $script;
    $cmd = '';
    foreach ($env as $k => $v) { $cmd .= $k . '=' . escapeshellarg($v) . ' '; }
    foreach ($argv as $a) { $cmd .= escapeshellarg($a) . ' '; }
    $spec = array(
        0 => array('pipe', 'r'),
        1 => array('file', $root . '/' . $tag . '.out', 'w'),
        2 => array('file', $root . '/' . $tag . '.err', 'w'),
    );
    $proc = proc_open($cmd, $spec, $pipes);
    if (!is_resource($proc)) { return false; }
    fclose($pipes[0]);
    return $proc;
}
/* Collect a child: returns array(rc, out, err). */
function finish_child($proc, $tag) {
    global $root;
    $rc  = is_resource($proc) ? proc_close($proc) : -1;
    $out = (string)@file_get_contents($root . '/' . $tag . '.out');
    $err = (string)@file_get_contents($root . '/' . $tag . '.err');
    return array($rc, $out, $err);
}
/* Show the child's own output, so a failure in CI displays the cause
 * instead of just a missing marker. */
function report_child($tag, $res) {
    echo "  child[$tag] rc={$res[0]} stdout=" . trim($res[1]) . "\n";
    if ($res[2] !== '') { echo "  child[$tag] stderr: " . trim($res[2]) . "\n"; }
}
$base_ini = array(
    'guard.rules_file'     => '',
    'guard.whitelist_file' => '',
    'guard.policy_dir'     => '',
);

/* ------------------------------------------------------------------ */
/* 1. Default: off — a LOG line is on disk the moment it is produced.  */
/* ------------------------------------------------------------------ */
check('guard.log_buffer defaults to 0 (historic per-line writes)',
      ini_get('guard.log_buffer') === '0');
exec("true buf-default");   /* real binary: silent */
$own = (string)@file_get_contents($log_path);
check('default: LOG line is readable from the same request (synchronous write)',
      lines_with($own, 'buf-default') === 1);

/* Generic buffered child: logs the BUF_LINES markers with exec(), then
 * (when BUF_DONE is set) signals the parent and holds until BUF_RELEASE
 * appears — so the parent inspects the log while the request is live. */
$hold_script = $root . '/hold.php';
file_put_contents($hold_script,
    "<?php\n" .
    "foreach (explode(',', (string)getenv('BUF_LINES')) as \$l) {\n" .
    "    if (\$l !== '') { exec('true ' . \$l); }\n" .
    "}\n" .
    "\$done = (string)getenv('BUF_DONE'); \$rel = (string)getenv('BUF_RELEASE');\n" .
    "if (\$done !== '') {\n" .
    "    touch(\$done);\n" .
    "    \$t = microtime(true);\n" .
    "    while (!file_exists(\$rel) && microtime(true) - \$t < 15) { usleep(50000); }\n" .
    "}\n" .
    "echo 'CHILD-OK', ((\$done !== '' && !file_exists(\$rel)) ? '-HOLD-TIMEOUT' : ''), \"\\n\";\n");

/* ------------------------------------------------------------------ */
/* 2. guard.log_buffer=1: nothing on disk mid-request, one batch at   */
/*    request end, chronological, one request_id for the request.     */
/* ------------------------------------------------------------------ */
$log_a = $root . '/a.log'; $done_a = $root . '/a.done'; $rel_a = $root . '/a.release';
$proc = spawn_child($php_bin, $ext_path,
    array_merge($base_ini, array(
        'guard.mode'       => 'log',
        'guard.log_file'   => $log_a,
        'guard.log_buffer' => '1',
    )),
    array('BUF_LINES' => 'buf-one,buf-two', 'BUF_DONE' => $done_a,
          'BUF_RELEASE' => $rel_a),
    $hold_script, 'a');
$reached = $proc !== false && wait_for_file($done_a);
check('buffered: child reached its mid-request marker', $reached);
if (!$reached && $proc !== false) { @touch($rel_a); }
$mid = (string)@file_get_contents($log_a);
check('buffered: no LOG line is on disk while the request is still running',
      lines_with($mid, 'buf-one') === 0 && lines_with($mid, 'buf-two') === 0);
@touch($rel_a);
$res_a = finish_child($proc, 'a');
if ($res_a[0] !== 0) { report_child('a', $res_a); }
$end = (string)@file_get_contents($log_a);
check('buffered: both LOG lines reach the file when the request ends',
      $res_a[0] === 0 && lines_with($end, 'buf-one') === 1 &&
      lines_with($end, 'buf-two') === 1);
check('buffered: the batch keeps chronological order',
      lines_with($end, 'buf-one') === 1 && lines_with($end, 'buf-two') === 1 &&
      strpos($end, 'buf-one') < strpos($end, 'buf-two'));
$rid1 = request_id_of($end, 'buf-one');
$rid2 = request_id_of($end, 'buf-two');
check('buffered: both lines of the request share the lazily built request_id',
      $rid1 !== null && $rid1 === $rid2 && $rid1 !== '-');

/* ------------------------------------------------------------------ */
/* 3. guard.log_buffer_size: the cap flushes immediately, once.       */
/* ------------------------------------------------------------------ */
$log_b = $root . '/b.log'; $done_b = $root . '/b.done'; $rel_b = $root . '/b.release';
$proc = spawn_child($php_bin, $ext_path,
    array_merge($base_ini, array(
        'guard.mode'         => 'log',
        'guard.log_file'     => $log_b,
        'guard.log_buffer'   => '1',
        'guard.log_buffer_size' => '1',   /* any line exceeds 1 byte */
    )),
    array('BUF_LINES' => 'buf-cap', 'BUF_DONE' => $done_b, 'BUF_RELEASE' => $rel_b),
    $hold_script, 'b');
$reached = $proc !== false && wait_for_file($done_b);
check('cap: child reached its mid-request marker', $reached);
if (!$reached && $proc !== false) { @touch($rel_b); }
$mid = (string)@file_get_contents($log_b);
check('cap: LOG line is already on disk once guard.log_buffer_size is exceeded',
      $reached && lines_with($mid, 'buf-cap') === 1);
@touch($rel_b);
$res_b = finish_child($proc, 'b');
if ($res_b[0] !== 0) { report_child('b', $res_b); }
$end = (string)@file_get_contents($log_b);
check('cap: the flushed line is not written again at request end',
      $res_b[0] === 0 && lines_with($end, 'buf-cap') === 1);

/* ------------------------------------------------------------------ */
/* 4. Chronological order: a BLOCK line flushes the buffered LOG lines */
/*    first, and a flush at request end honours a rotation.           */
/* ------------------------------------------------------------------ */
$rules_d = $root . '/rules.txt';
file_put_contents($rules_d, "exec\t.*danger.*\n");
$log_d = $root . '/d.log';
$order_script = $root . '/order.php';
file_put_contents($order_script,
    "<?php\n" .
    "\$log = getenv('BUF_LOG'); \$rot = \$log . '.rotated';\n" .
    "exec('true buf-order-log');          /* LOG: buffered */\n" .
    "\$blocked = false;\n" .
    "try { exec('true danger-marker'); }  /* rule .*danger.* */\n" .
    "catch (Throwable \$e) { \$blocked = true; }\n" .
    "echo \$blocked ? 'D-BLOCKED' : 'D-ALLOWED', \"\\n\";\n" .
    "/* The BLOCK line was written synchronously, so the stream is now\n" .
    " * cached on the live file.  Rotate and let the <= 1 s revalidation\n" .
    " * window pass. */\n" .
    "rename(\$log, \$rot);\n" .
    "touch(\$log);\n" .
    "sleep(2);\n" .
    "exec('true buf-order-after');        /* LOG: buffered until RSHUTDOWN */\n");
$proc = spawn_child($php_bin, $ext_path,
    array_merge($base_ini, array(
        'guard.mode'        => 'block_pattern',
        'guard.rules_file'  => $rules_d,
        'guard.policy_owner' => $uid,
        'guard.policy_group' => $gid,
        'guard.log_file'    => $log_d,
        'guard.log_buffer'  => '1',
    )),
    array('BUF_LOG' => $log_d),
    $order_script, 'd');
$res_d = finish_child($proc, 'd');
if ($res_d[0] !== 0) { report_child('d', $res_d); }
$old = (string)@file_get_contents($log_d . '.rotated');
$new = (string)@file_get_contents($log_d);
check('order: the rule-matching call is blocked', strpos($res_d[1], 'D-BLOCKED') !== false);
check('order: the buffered LOG line is flushed before the BLOCK line',
      lines_with($old, 'buf-order-log') === 1 &&
      strpos($old, '| BLOCK' . "\t" . '.*danger.*') !== false &&
      strpos($old, 'buf-order-log') < strpos($old, 'danger-marker'));
check('rotation: the flush at request end lands in the NEW file',
      lines_with($new, 'buf-order-after') === 1 &&
      lines_with($old, 'buf-order-after') === 0);
check('rotation: pre-rotation lines stay in the rotated file',
      lines_with($old, 'buf-order-log') === 1 &&
      lines_with($new, 'buf-order-log') === 0);

/* ------------------------------------------------------------------ */
/* 5. guard.log_format=json + guard.log_buffer=1: the batch is JSON.  */
/* ------------------------------------------------------------------ */
$log_e = $root . '/e.log';
$proc = spawn_child($php_bin, $ext_path,
    array_merge($base_ini, array(
        'guard.mode'       => 'log',
        'guard.log_file'   => $log_e,
        'guard.log_buffer' => '1',
        'guard.log_format' => 'json',
    )),
    array('BUF_LINES' => 'buf-json-one,buf-json-two'),
    $hold_script, 'e');
$res_e = finish_child($proc, 'e');
if ($res_e[0] !== 0) { report_child('e', $res_e); }
$end = (string)@file_get_contents($log_e);
$lines = array_values(array_filter(explode("\n", $end), 'strlen'));
if (!function_exists('json_decode')) {
    echo "SKIP: JSON check needs ext/json\n";
} else {
    $objs = array(); $keys = array();
    foreach ($lines as $l) { $o = json_decode($l, true); $objs[] = $o; $keys[] = is_array($o) ? implode(',', array_keys($o)) : 'invalid'; }
    check('json: exactly two LOG lines arrive in the batch', count($lines) === 2);
    check('json: every buffered line is a valid JSON object with action=LOG, func=exec',
          count($objs) === 2 && is_array($objs[0]) && is_array($objs[1]) &&
          $objs[0]['action'] === 'LOG' && $objs[1]['action'] === 'LOG' &&
          $objs[0]['func'] === 'exec' && $objs[1]['func'] === 'exec' &&
          strpos($objs[0]['args'], 'buf-json-one') !== false &&
          strpos($objs[1]['args'], 'buf-json-two') !== false);
    check('json: every line carries the identical key set',
          count($keys) === 2 && $keys[0] === $keys[1] && count(explode(',', $keys[0])) === 17);
}

/* ------------------------------------------------------------------ */
/* 6. pcntl_fork() mid-request: the child must not flush a second copy  */
/*    of the parent's buffered LOG lines.                               */
/* ------------------------------------------------------------------ */
if (!extension_loaded('pcntl')) {
    echo "SKIP: pcntl_fork scenario needs ext/pcntl\n";
} else {
    $log_f = $root . '/f.log';
    $fork_script = $root . '/fork.php';
    file_put_contents($fork_script,
        "<?php\n" .
        "exec('true buf-prefork');                 /* LOG: buffered            */\n" .
        "\$pid = pcntl_fork();\n" .
        "if (\$pid === 0) {\n" .
        "    exec('true buf-child');              /* child: starts empty      */\n" .
        "    exit(0);\n" .
        "}\n" .
        "exec('true buf-parent-after');            /* parent keeps its buffer  */\n" .
        "pcntl_waitpid(\$pid, \$status);\n" .
        "echo 'FORK-OK', \"\\n\";\n");
    $proc = spawn_child($php_bin, $ext_path,
        array_merge($base_ini, array(
            'guard.mode'       => 'log',
            'guard.log_file'   => $log_f,
            'guard.log_buffer' => '1',
        )),
        array('BUF_LOG' => $log_f),
        $fork_script, 'f');
    $res_f = finish_child($proc, 'f');
    if ($res_f[0] !== 0 || strpos($res_f[1], 'FORK-OK') === false) { report_child('f', $res_f); }
    $end = (string)@file_get_contents($log_f);
    check('fork: the child finished cleanly', $res_f[0] === 0 && strpos($res_f[1], 'FORK-OK') !== false);
    check('fork: LOG lines buffered before the fork are written exactly once (not once per process)',
          lines_with($end, 'buf-prefork') === 1);
    check('fork: parent and child each log their own post-fork line once',
          lines_with($end, 'buf-parent-after') === 1 && lines_with($end, 'buf-child') === 1);
}

/* ------------------------------------------------------------------ */
cleanup();

function cleanup() {
    global $root;
    foreach (glob($root . '/*') as $f) { @unlink($f); }
    @rmdir($root);
}

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
