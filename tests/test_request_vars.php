<?php
// tests/test_request_vars.php
//
// guard.log_request_vars=1 captures $_GET/$_POST/$_COOKIE on BLOCK lines
// (the exploit payload usually lives there), redacts secret-looking keys,
// and leaves non-BLOCK lines untouched.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.log_request_vars=1
//   -d guard.allow_runtime_reload=1
//   -d guard.log_file=<temp>
//   -d guard.policy_owner=<uid of the test user> (same for group)

$rules_path     = ini_get('guard.rules_file');
$whitelist_path = ini_get('guard.whitelist_file');
$log_path       = ini_get('guard.log_file');

if ($rules_path === '' || $rules_path === false) {
    fwrite(STDERR, "test: guard.rules_file not set\n");
    exit(2);
}

file_put_contents($rules_path, "exec\t.*\n");
file_put_contents($whitelist_path, "");

guard_reload();

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

/* Populate the request superglobals directly (CLI: the arrays are
 * materialised by the auto-global machinery once guard forces it). */
$_GET['cmd']  = 'shell_exec';
$_GET['file'] = '/etc/passwd';
$_POST['password']  = 'hunter2';
$_POST['auth_token'] = 'abcdef123';
$_COOKIE['session'] = 'sess-xyz';
$_SERVER['HTTP_REFERER'] = 'http://attacker.example/entry.html';

$thrown = false;
try { exec("payload probe"); } catch (Throwable $e) { $thrown = true; }
check('exec() is blocked, producing a BLOCK line', $thrown);

$log = @file_get_contents($log_path);
$line = '';
foreach (explode("\n", (string)$log) as $l) {
    if (strpos($l, '| exec |') !== false &&
        strpos($l, "| BLOCK\t") !== false) {
        $line = $l;
    }
}
check('BLOCK line captures GET vars (cmd=, file=)',
      strpos($line, 'GET[cmd=shell_exec, file=/etc/passwd]') !== false);
check('secret POST keys are redacted to an ERE shape',
      strpos($line, 'password=[a-z0-9]{7}') !== false &&
      strpos($line, 'auth_token=[a-z0-9]{9}') !== false);
check('secret values do not reach the log',
      strpos($line, 'hunter2') === false &&
      strpos($line, 'abcdef123') === false);
check('COOKIE session key redacted to its shape',
      strpos($line, 'COOKIE[session=[a-z-]{8}]') !== false);
check('referer captured as the trailing field',
      strpos($line, "\tGET[cmd=shell_exec, file=/etc/passwd] POST[password=[a-z0-9]{7}, auth_token=[a-z0-9]{9}] COOKIE[session=[a-z-]{8}]\thttp://attacker.example/entry.html") !== false);

/* LOG-mode / ALLOW lines must not carry the vars field: flip to a
 * non-blocked call under the same INI. */
/* system() has no rule here, so it is allowed and logged as LOG. */
try { system("true allowed-probe"); } catch (Throwable $e) { }
$log2 = @file_get_contents($log_path);
$line2 = '';
foreach (explode("\n", (string)$log2) as $l) {
    if (strpos($l, '| system |') !== false &&
        strpos($l, "| LOG\t") !== false) {
        $line2 = $l;
    }
}
check('non-BLOCK lines do not carry request vars',
      strpos($line2, 'GET[') === false);

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
