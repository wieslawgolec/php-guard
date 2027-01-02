<?php
// tools/test-rule.php — offline php-guard rule tester (CLI wrapper).
//
// Dry-run payloads against a real rules.conf / whitelist.conf without
// touching a web request: the rule engine is the extension itself, run
// in a fresh CLI process at request startup via guard.test_rule.  The
// report shows the raw AND shell-normalized arguments (what the regex
// engine actually sees after quote stripping, ${IFS} expansion, ANSI-C
// decoding, glob expansion and inline base64 decoding), every matching
// rule and whitelist entry, and the verdict each operating mode would
// produce.  Nothing is blocked and nothing is logged — the tester
// forces guard.mode=none for its request.
//
// Usage:
//   php tools/test-rule.php --func=exec --args='rm -rf ${IFS}/tmp' \
//       [--rules=FILE] [--whitelist=FILE] [--file=PATH] \
//       [--extension=/path/to/guard.so] [--php=/path/to/php] [--help]
//
//   --func NAME        hooked function name to test (exec, system, eval, ...)
//   --args STRING      argument string to test; may be given multiple times
//                      (one report per value)
//   --rules FILE       rules file to test (default: whatever the child PHP
//                      is configured with — its php.ini guard.rules_file)
//   --whitelist FILE   whitelist file to test (same defaulting)
//   --file PATH        value rules with a file= condition are matched
//                      against (the file the call would be made from)
//   --extension PATH   path to guard.so when it is not loaded by the
//                      php.ini the child PHP reads (build trees etc.)
//   --php BINARY       PHP binary to run the test under (default: the one
//                      running this script)
//   --help             this help
//
// Examples:
//   php tools/test-rule.php --func=exec --args="c'u'rl http://10.0.0.1/x" \
//       --rules=examples/paranoid-read-only.rules.conf
//
//   for a in 'cat /etc/passwd' 'echo b2NzY3JpcHQ=|base64 -d|sh'; do
//       php tools/test-rule.php --func=exec --args="$a" \
//           --rules=/etc/php-guard/8.6/rules.conf \
//           --file=/var/www/html/index.php
//   done
//
// Notes:
//   - Arguments containing double quotes (") cannot be passed through
//     the INI layer; single quotes work fine (and are the interesting
//     case for shell-obfuscation payloads anyway).
//   - The child runs `php -r '1;'` (a no-op statement, never an empty
//     payload): PHP 7.0-7.4 exit with 254 when the -r code compiles to
//     a NULL op_array, which an empty string always does on those
//     versions.
//   - header/user_agent rule conditions never match in the tester
//     (there is no request context); file= works via --file.

$GUARD_FUNCS = array(
    'exec', 'system', 'shell_exec', 'passthru', 'proc_open', 'popen',
    'pcntl_exec', 'putenv', 'dl', 'assert', 'mail', 'mb_send_mail',
    'imap_open', 'error_log', 'eval', 'include',
);

function usage($code) /* : void */
{
    $self = basename($_SERVER['PHP_SELF'] ?: 'tools/test-rule.php');
    fwrite($code === 0 ? STDOUT : STDERR, <<<TXT
Usage: php $self --func=NAME --args=STRING [options]

Offline php-guard rule tester: evaluates a sample call against a real
rules.conf / whitelist.conf using the extension's own rule engine and
prints raw/normalized args, matching entries and per-mode verdicts.

Options:
  --func NAME        hooked function to test (exec, system, eval, ...)
  --args STRING      argument string; repeatable (one report per value)
  --rules FILE       rules file (default: the child PHP's guard.rules_file)
  --whitelist FILE   whitelist file (same defaulting)
  --file PATH        value for file= rule conditions (calling file)
  --extension PATH   guard.so path when php.ini does not load it
  --php BINARY       PHP binary for the test run (default: this one)
  --help             show this help

TXT
    );
    exit($code);
}

$opts = getopt('', array(
    'rules:', 'whitelist:', 'func:', 'args:', 'file:',
    'extension:', 'php:', 'help',
));

if (isset($opts['help'])) {
    usage(0);
}
if (!isset($opts['func']) || !isset($opts['args'])) {
    fwrite(STDERR, "error: --func and --args are required\n\n");
    usage(2);
}

$func = is_array($opts['func']) ? $opts['func'][0] : $opts['func'];
$argsList = is_array($opts['args']) ? $opts['args'] : array($opts['args']);
$phpBin  = isset($opts['php']) ? $opts['php'] : PHP_BINARY;

if (!in_array($func, $GUARD_FUNCS, true)) {
    fwrite(STDERR, "warning: '$func' is not a function php-guard hooks; " .
        "only wildcard (*) rules can match it\n");
}

// Argument vector for the child PHP.  Each element is passed through
// escapeshellarg() at the end, so values may contain any character
// except the INI-layer limitation on double quotes documented above.
$childArgv = array();

if (isset($opts['extension'])) {
    $childArgv[] = '-d';
    $childArgv[] = 'extension=' . (is_array($opts['extension'])
        ? $opts['extension'][0] : $opts['extension']);
} elseif (!extension_loaded('guard')) {
    // Try the normal installed layout (guard.so in extension_dir).
    $childArgv[] = '-d';
    $childArgv[] = 'extension=guard.so';
}

// Offline testing of arbitrary rule files: skip the hardened ownership
// checks (guard.policy_owner/group="*" — a documented opt-out).  This
// affects only the child test process, never a served request.
$childArgv[] = '-d';
$childArgv[] = 'guard.policy_owner=*';
$childArgv[] = '-d';
$childArgv[] = 'guard.policy_group=*';

// Map wrapper options onto the INI directives of the child PHP.
$optToIni = array(
    'rules'     => 'guard.rules_file',
    'whitelist' => 'guard.whitelist_file',
    'file'      => 'guard.test_rule_file',
);
foreach ($optToIni as $optName => $iniName) {
    if (isset($opts[$optName])) {
        $val = is_array($opts[$optName]) ? $opts[$optName][0] : $opts[$optName];
        if ($val !== '' && $val !== false) {
            $childArgv[] = '-d';
            $childArgv[] = $iniName . '=' . $val;
        }
    }
}

$exit = 0;
foreach ($argsList as $argStr) {
    // The tested call goes in guard.test_rule.  The inner double quotes
    // are required: PHP parses unquoted -d values as INI expressions,
    // so a payload containing | or & would be mangled without them.
    $argv = $childArgv;
    $argv[] = '-d';
    $argv[] = 'guard.test_rule="' . $func . ' ' . $argStr . '"';
    // Non-empty no-op payload; see the note in the file header.
    $argv[] = '-r';
    $argv[] = '1;';

    $cmd = escapeshellarg($phpBin);
    foreach ($argv as $a) {
        $cmd .= ' ' . escapeshellarg($a);
    }

    $out = array();
    $code = 0;
    exec($cmd, $out, $code);

    $text = implode("\n", $out) . "\n";
    echo $text;

    if ($code !== 0) {
        fwrite(STDERR, "error: test run exited with code $code\n");
        $exit = 1;
    } elseif (strpos($text, 'offline rule tester') === false) {
        fwrite(STDERR, "error: the php-guard rule tester did not run — is " .
            "the guard extension loadable? Pass --extension=/path/to/guard.so" .
            " when it is not enabled in the php.ini of $phpBin\n");
        $exit = 1;
    }
}

exit($exit);
