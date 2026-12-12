<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;

/** Локальный аудит: версия и настройки PHP. */
class LocalPhp
{
    // ветка PHP => дата окончания поддержки безопасности
    private static $eol = [
        '5.6' => '2018-12-31', '7.0' => '2019-01-10', '7.1' => '2019-12-01', '7.2' => '2020-11-30',
        '7.3' => '2021-12-06', '7.4' => '2022-11-28', '8.0' => '2023-11-26', '8.1' => '2025-12-31',
        '8.2' => '2026-12-31', '8.3' => '2027-12-31', '8.4' => '2028-12-31', '8.5' => '2029-12-31',
    ];

    public static function run(array $t, Findings $f)
    {
        $branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $p = ['version' => PHP_VERSION, 'branch' => $branch];
        if (isset(self::$eol[$branch])) {
            $end = strtotime(self::$eol[$branch]);
            $p['date'] = date('d.m.Y', $end);
            if ($end < time()) {
                $f->add('php_eol', $p);
            } elseif ($end < time() + 120 * 86400) {
                $f->add('php_eol_soon', $p);
            } else {
                $f->add('php_supported', $p);
            }
        } elseif (version_compare($branch, '5.6', '<')) {
            $p['date'] = '—';
            $f->add('php_eol', $p);
        } else {
            $p['date'] = '—';
            $f->add('php_supported', $p);
        }

        $on = function ($name) {
            $v = strtolower(trim((string) ini_get($name)));
            return $v !== '' && $v !== '0' && $v !== 'off' && $v !== 'no' && $v !== 'false' && $v !== 'stderr';
        };
        $before = count($f->items);

        if ($on('display_errors')) {
            $f->add('php_display_errors');
        }
        if (!$on('log_errors')) {
            $f->add('php_log_errors');
        }
        if ($on('expose_php')) {
            $f->add('php_expose');
        }
        if ($on('allow_url_include')) {
            $f->add('php_url_include');
        }
        if (!$on('session.cookie_httponly')) {
            $f->add('php_sess_httponly');
        }
        if (!$on('session.use_strict_mode')) {
            $f->add('php_sess_strict');
        }
        if (trim((string) ini_get('session.cookie_samesite')) === '') {
            $f->add('php_sess_samesite');
        }
        if (!$on('session.cookie_secure') && \FuryShield\Util::isHttps()) {
            $f->add('php_sess_secure');
        }

        $gc = (int) ini_get('session.gc_maxlifetime');
        $cl = (int) ini_get('session.cookie_lifetime');
        if ($gc > 14 * 86400 || $cl > 30 * 86400) {
            $f->add('php_sess_long', ['days' => (int) floor(max($gc, $cl) / 86400)]);
        }

        $disabled = array_filter(array_map('trim', explode(',', (string) ini_get('disable_functions'))));
        $danger = [];
        foreach (['exec', 'system', 'shell_exec', 'passthru', 'proc_open', 'popen'] as $fn) {
            if (function_exists($fn) && !in_array($fn, $disabled, true)) {
                $danger[] = $fn;
            }
        }
        if ($danger) {
            $f->add('php_danger_funcs', [], implode(', ', $danger));
        }
        if (trim((string) ini_get('open_basedir')) === '') {
            $f->add('php_open_basedir');
        }

        if (count($f->items) === $before) {
            $f->add('php_config_ok');
        }
        $note = PHP_SAPI === 'cli' ? Lang::ui('note_php_cli') : '';
        return ['status' => 'done', 'note' => $note];
    }
}
