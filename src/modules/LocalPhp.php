<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\VulnDb;

/** Локальный аудит: версия и настройки PHP. */
class LocalPhp
{
    // ветка PHP => дата окончания поддержки безопасности
    private static $eol = [
        '5.6' => '2018-12-31', '7.0' => '2019-01-10', '7.1' => '2019-12-01', '7.2' => '2020-11-30',
        '7.3' => '2021-12-06', '7.4' => '2022-11-28', '8.0' => '2023-11-26', '8.1' => '2025-12-31',
        '8.2' => '2026-12-31', '8.3' => '2027-12-31', '8.4' => '2028-12-31', '8.5' => '2029-12-31',
    ];

    /** Дата окончания поддержки ветки (timestamp) или null, если ветка неизвестна. */
    public static function eolTime($branch)
    {
        if (isset(self::$eol[$branch])) {
            return strtotime(self::$eol[$branch]);
        }
        return version_compare($branch, '5.6', '<') ? 0 : null;
    }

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

        // известные уязвимости в этой сборке PHP
        if ($pv = VulnDb::php(PHP_VERSION)) {
            // пакеты дистрибутивов получают исправления без смены номера версии
            $distro = (bool) preg_match('/ubuntu|deb|\.el\d|alpine/i', PHP_VERSION . (defined('PHP_EXTRA_VERSION') ? PHP_EXTRA_VERSION : ''));
            $ini = (string) php_ini_loaded_file();
            if (!$distro && (strpos($ini, '/etc/php/') === 0 || strpos($ini, '/etc/php.d') === 0 || strpos($ini, '/etc/php.ini') === 0
                || strpos((string) PHP_BINARY, '/usr/bin/') === 0 || strpos((string) PHP_BINARY, '/usr/sbin/') === 0)) {
                $distro = true;
            }
            $vp = ['version' => PHP_VERSION, 'fixed' => $pv['fixed'], 'cve' => $pv['cve'], 'date' => VulnDb::date()];
            if ($distro) {
                $f->add('vuln_php_distro', $vp);
            } else {
                $f->add('vuln_php', $vp, '', $pv['level'] === 'exploited' ? 'high' : 'medium');
            }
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

        if (!$on('session.use_only_cookies') || $on('session.use_trans_sid')) {
            $f->add('php_sess_url');
        }
        $sp = trim((string) ini_get('session.save_path'));
        $spDir = $sp === '' ? sys_get_temp_dir() : preg_replace('/^.*;/', '', $sp);
        if (ini_get('session.save_handler') === 'files' && in_array(rtrim($spDir, '/'), ['/tmp', '/var/tmp'], true)) {
            $f->add('php_sess_path', [], $spDir);
        }
        if ($on('allow_url_fopen')) {
            $f->add('php_url_fopen');
        }
        if ($on('enable_dl')) {
            $f->add('php_enable_dl');
        }
        if ($on('display_startup_errors') && !$on('display_errors')) {
            $f->add('php_display_errors');
        }
        if (extension_loaded('xdebug')) {
            $f->add('php_xdebug');
        }
        if (trim((string) ini_get('memory_limit')) === '-1' && PHP_SAPI !== 'cli') {
            $f->add('php_memory_unlimited');
        }
        $bytes = function ($v) {
            $v = trim((string) $v);
            $n = (float) $v;
            $u = strtolower(substr($v, -1));
            return $n * ($u === 'g' ? 1073741824 : ($u === 'm' ? 1048576 : ($u === 'k' ? 1024 : 1)));
        };
        if ($bytes(ini_get('post_max_size')) > 100 * 1048576 || trim((string) ini_get('post_max_size')) === '0') {
            $f->add('php_post_large', ['value' => ini_get('post_max_size')]);
        }
        if ($on('mysqli.allow_local_infile')) {
            $f->add('php_local_infile');
        }
        if ($on('session.upload_progress.enabled') && VulnDb::php(PHP_VERSION)) {
            $f->add('php_upload_progress', ['date' => VulnDb::date()]);
        }
        if (PHP_SAPI !== 'cli' && ini_get('cgi.fix_pathinfo') === '1' && !empty($_SERVER['SERVER_SOFTWARE']) && stripos($_SERVER['SERVER_SOFTWARE'], 'nginx') !== false) {
            $f->add('php_fix_pathinfo');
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
