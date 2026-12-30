<?php
// tests/test_putenv_redact.php
//
// guard.redact_putenv=1 (default) redacts the VALUE of secret-looking
// names in putenv() arguments on log lines, replacing it with an ERE
// shape of the value ("SECRET=abc" -> "SECRET=[a-z0-9]{3}") so a
// whitelist rule can be written straight from the log.  Matching still
// sees the raw arguments, so rules are unaffected; non-secret names
// (PATH) pass through unchanged.
//
// Run twice in CI: once with the default (redaction on) and once with
//   GUARD_PTV_NO_REDACT=1 php -d guard.redact_putenv=0 ...
// to assert that the feature can be disabled.
//
// Requires:
//   -d guard.mode=block_pattern
//   -d guard.rules_file=<temp>      (this test writes an exec rule)
//   -d guard.log_file=<temp>
//   -d guard.redact_putenv=1        (or 0 with GUARD_PTV_NO_REDACT=1)
//   -d guard.policy_owner=<uid> / policy_group=<gid> of the test user

$rules_path = ini_get('guard.rules_file');
$log_path   = ini_get('guard.log_file');

if ($rules_path === '' || $rules_path === false) {
    fwrite(STDERR, "test: guard.rules_file not set\n");
    exit(2);
}

file_put_contents($rules_path, "exec\t.*\n");
guard_reload();

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

$no_redact = getenv('GUARD_PTV_NO_REDACT') ? true : false;

putenv("SECRET_TOKEN=abc123XYZ");
putenv("jwt_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-");
putenv("PATH=/usr/bin");
putenv("LD_PRELOAD=/tmp/x.so");
if ($no_redact) {
    putenv("SECRET_TOKEN=zzzZZZ999");
}

$thrown = false;
try { exec("putenv redact probe"); } catch (Throwable $e) { $thrown = true; }
check('exec() blocked by its rule (putenv stays allowed)', $thrown);

$log = @file_get_contents($log_path);
$line = '';
foreach (explode("\n", (string)$log) as $l) {
    if (strpos($l, '| putenv |') !== false) {
        $line .= $l . "\n";   // each putenv call logs its own line
    }
}
check('putenv() calls are logged', $line !== '');

if ($no_redact) {
    check('guard.redact_putenv=0 leaves values verbatim',
          strpos($line, 'SECRET_TOKEN=zzzZZZ999') !== false);
} else {
    check('secret value redacted to its ERE shape',
          strpos($line, 'SECRET_TOKEN=[A-Za-z0-9]{9}') !== false);
    check('jwt value redacted to the JWT shape',
          strpos($line,
                 'jwt_token=[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+')
          !== false);
    check('LD_PRELOAD value redacted',
          strpos($line, 'LD_PRELOAD=[a-z/') !== false &&
          strpos($line, '/tmp/x.so') === false);
    check('non-secret names pass through unchanged',
          strpos($line, 'PATH=/usr/bin') !== false);
    check('raw secret values do not reach the log',
          strpos($line, 'abc123XYZ') === false &&
          strpos($line, 'eyJhbGciOiJIUzI1NiJ9') === false);
}

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
