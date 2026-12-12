<?php
/**
 * FuryShield — запуск из командной строки.
 *
 *   php cli.php site example.com [--html=report.html] [--json=report.json]
 *   php cli.php server [--path=/var/www/site] [--html=report.html] [--json=report.json]
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__ . '/src/bootstrap.php';

use FuryShield\Lang;
use FuryShield\Scanner;
use FuryShield\Util;

$args = array_slice($argv, 1);
$mode = array_shift($args);
$opts = [];
$rest = [];
foreach ($args as $a) {
    if (preg_match('/^--([a-z\-]+)(?:=(.*))?$/', $a, $m)) {
        $opts[$m[1]] = isset($m[2]) ? $m[2] : true;
    } else {
        $rest[] = $a;
    }
}
if (!in_array($mode, ['site', 'server'], true) || ($mode === 'site' && !$rest)) {
    fwrite(STDERR, "FuryShield " . FS_VERSION . "\n\n"
        . "  php cli.php site example.com [--html=report.html] [--json=report.json]\n"
        . "  php cli.php server [--path=/var/www/site] [--html=report.html] [--json=report.json]\n\n"
        . Lang::ui('legal') . "\n");
    exit(2);
}

$tty = function_exists('posix_isatty') && @posix_isatty(STDOUT) && !isset($opts['no-color']);
$c = function ($code, $text) use ($tty) {
    return $tty ? "\033[" . $code . 'm' . $text . "\033[0m" : $text;
};
$ui = Lang::ui();

echo $c('1', 'FuryShield ' . FS_VERSION) . ' — ' . $ui[$mode === 'site' ? 'mode_site' : 'mode_server'] . "\n\n";
$input = $mode === 'site' ? $rest[0] : (isset($opts['path']) && $opts['path'] !== true ? $opts['path'] : '');
$report = Scanner::full($mode, $input, function ($m) {
    echo '  … ' . $m['title'] . "\n";
});
if (isset($report['error'])) {
    fwrite(STDERR, "\n" . $report['error'] . "\n");
    exit(2);
}

$colors = ['critical' => '1;31', 'high' => '31', 'medium' => '33', 'low' => '36', 'info' => '90', 'ok' => '32'];
$order = array_flip(array_keys($colors));
$findings = $report['findings'];
usort($findings, function ($a, $b) use ($order) {
    return $order[$a['severity']] - $order[$b['severity']];
});
echo "\n";
foreach ($findings as $f) {
    $label = str_pad('[' . $ui['sev_' . $f['severity']] . ']', 18 + (strlen($ui['sev_' . $f['severity']]) - (function_exists('mb_strlen') ? mb_strlen($ui['sev_' . $f['severity']]) : strlen($ui['sev_' . $f['severity']]))));
    echo $c($colors[$f['severity']], $label) . ' ' . $f['title'] . "\n";
    if ($f['evidence'] !== '' && !in_array($f['severity'], ['ok'], true)) {
        echo $c('90', '                   ' . str_replace("\n", "\n                   ", $f['evidence'])) . "\n";
    }
}
foreach ($report['modules'] as $m) {
    if ($m['status'] !== 'done') {
        echo $c('90', "\n" . $m['title'] . ': ' . $ui['step_' . $m['status']] . ($m['note'] ? ' — ' . $m['note'] : '')) . "\n";
    }
}
echo "\n" . $c('1', $ui['grade_label'] . ': ' . $report['grade'] . ' (' . $report['score'] . ' ' . $ui['score_of'] . ')') . ' — ' . \FuryShield\Scanner::score($report['findings'])['verdict'] . "\n";

if (isset($opts['json']) && $opts['json'] !== true) {
    file_put_contents($opts['json'], json_encode($report, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE));
    echo 'JSON: ' . $opts['json'] . "\n";
}
if (isset($opts['html']) && $opts['html'] !== true) {
    file_put_contents($opts['html'], Scanner::standaloneHtml($report));
    echo 'HTML: ' . $opts['html'] . "\n";
}
// код возврата удобен для автоматизации: 1 — есть критические или серьёзные проблемы
exit($report['counts']['critical'] + $report['counts']['high'] > 0 ? 1 : 0);
