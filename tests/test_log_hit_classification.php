<?php
// tests/test_log_hit_classification.php
//
// mode=log never blocks, but every hooked call is classified against the
// whitelist and the rules: the LOG line's rule field records "(whitelist)",
// the matched rule pattern (including rules that would block in
// block_pattern mode), or stays empty when nothing matched.  The WeCom
// notifier's LOG_HIT_FILTER builds on this.
//
// Requires:
//   -d guard.mode=log
//   -d guard.allow_runtime_reload=1
//   -d guard.rules_file=<temp>
//   -d guard.whitelist_file=<temp>
//   -d guard.log_file=<temp>
//   -d guard.policy_owner=<uid of the test user> (same for group)

$rules_path     = ini_get('guard.rules_file');
$whitelist_path = ini_get('guard.whitelist_file');
$log_path       = ini_get('guard.log_file');

if ($rules_path === '' || $rules_path === false) {
    fwrite(STDERR, "test: guard.rules_file not set\n");
    exit(2);
}

/* Commands are chosen so LOG mode can really execute them (it never
 * blocks): true/false are silent, "echo" output stays inside exec(). */
file_put_contents($rules_path,
    "exec\t^false\n" .
    "exec\t^true\t\taction=log\n");
file_put_contents($whitelist_path, "exec\t^true safe$\n");
guard_reload();

$passed = 0; $failed = 0;
function check(string $desc, bool $ok) {
    global $passed, $failed;
    if ($ok) { echo "PASS: $desc\n"; $passed++; }
    else     { echo "FAIL: $desc\n"; $failed++; }
}

function log_line_for(string $log, string $func): string {
    /* Calls run in sequence, so the LAST line for a function is the one
     * the current step just produced. */
    $found = '';
    foreach (explode("\n", $log) as $l) {
        if (strpos($l, "| $func |") !== false) {
            $found = $l;
        }
    }
    return $found;
}

/* 1. Whitelisted call: passes (log mode always passes) and the LOG line
 *    names the whitelist instead of showing an empty rule. */
$thrown = false;
try { exec("true safe"); } catch (Throwable $e) { $thrown = true; }
check('exec() matching the whitelist passes in LOG mode', !$thrown);
$line = log_line_for(file_get_contents($log_path), 'exec');
check('whitelisted call is logged with rule "(whitelist)"',
      strpos($line, "| LOG\t(whitelist)") !== false);

/* 2. Call matching a blocking rule: still passes in LOG mode, but the LOG
 *    line shows the pattern that would block it in block_pattern mode. */
$thrown = false;
ob_start();
try { exec("false", $out, $rc); } catch (Throwable $e) { $thrown = true; }
ob_end_clean();
check('exec() matching a blocking rule still passes in LOG mode', !$thrown);
$line = log_line_for(file_get_contents($log_path), 'exec');
check('rule-matching call is logged with the rule pattern',
      strpos($line, "| LOG\t^false") !== false);

/* 3. action=log rule match: the LOG line names the staged rule. */
ob_start();
exec("true --img 1.png");
ob_end_clean();
$line = log_line_for(file_get_contents($log_path), 'exec');
check('action=log match is logged with its pattern',
      strpos($line, "| LOG\t^true") !== false);

/* 4. Call nothing matches: empty rule field — the pre-classification
 *    behaviour, kept for clean traffic. */
ob_start();
system("true nothing-matches");
ob_end_clean();
$log = file_get_contents($log_path);
check('call no rule cares about keeps an empty rule field',
      strpos($log, "| system |") !== false &&
      strpos($log, "| LOG\t\t") !== false);

/* 5. eval() is classified too (goes through guard_check_block). */
file_put_contents($whitelist_path, "exec\t^true safe$\neval\t^// phpguard-hit$\n");
guard_reload();
eval("// phpguard-hit");
$line = log_line_for(file_get_contents($log_path), 'eval');
check('whitelisted eval() is logged with rule "(whitelist)"',
      strpos($line, "| LOG\t(whitelist)") !== false);

echo "\n=== Summary ===\nPassed: $passed\nFailed: $failed\n";
exit($failed > 0 ? 1 : 0);
