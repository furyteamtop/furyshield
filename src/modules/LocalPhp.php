<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;
use FuryShield\Sys;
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
        $distro = Sys::phpFromDistro();
        $os = $distro ? Sys::osSupport() : null;
        $pv = VulnDb::php(PHP_VERSION);
        // при найденной уязвимости «зелёную» находку о поддержке версии не показываем
        $vulnShown = $pv && !$distro;
        $end = isset(self::$eol[$branch]) ? strtotime(self::$eol[$branch]) : (version_compare($branch, '5.6', '<') ? 0 : null);
        $p['date'] = $end ? date('d.m.Y', $end) : '—';

        if ($end !== null && $end < time() && $os && $os['end'] > time()) {
            // ветка закрыта на php.net, но пакет сопровождает дистрибутив до конца своей поддержки
            $f->add('php_distro_supported', ['version' => PHP_VERSION, 'branch' => $branch, 'os' => $os['name'], 'date' => date('d.m.Y', $os['end'])]);
        } elseif ($end !== null && $end < time()) {
            $f->add('php_eol', $p);
        } elseif ($end !== null && $end < time() + 120 * 86400 && !($os && $os['end'] > time() + 120 * 86400)) {
            $f->add('php_eol_soon', $p);
        } elseif (!$vulnShown) {
            $f->add('php_supported', $p);
        }

        // известные уязвимости в этой сборке PHP
        if ($pv) {
            // пакеты дистрибутивов получают исправления без смены номера версии
            $vp = ['version' => PHP_VERSION, 'fixed' => $pv['fixed'], 'cve' => $pv['cve'], 'date' => VulnDb::date()];
            if ($distro) {
                $f->add('vuln_php_distro', $vp);
            } else {
                $f->add('vuln_php', $vp, '', $pv['level'] === 'exploited' ? 'high' : 'medium');
            }
        }

        // Настройки: из командной строки читаем конфигурацию PHP-FPM, а не консольного PHP
        $fpm = Sys::fpmIni();
        $cli = PHP_SAPI === 'cli';
        $get = function ($name) use ($fpm) {
            if ($fpm && array_key_exists($name, $fpm['values'])) {
                return (string) $fpm['values'][$name];
            }
            return (string) ini_get($name);
        };
        $on = function ($name) use ($get) {
            $v = strtolower(trim($get($name)));
            return $v !== '' && $v !== '0' && $v !== 'off' && $v !== 'no' && $v !== 'false' && $v !== 'none' && $v !== 'stderr';
        };
        // консольный PHP без конфигурации FPM: настройки сессий и вывода к сайту не относятся
        $webCfg = !$cli || $fpm;
        $before = count($f->items);

        // Используются ли сессии PHP: если в коде сайта нет session_start(), находки о сессиях — только к сведению
        $sessions = self::usesSessions(isset($t['root']) ? $t['root'] : '');
        $sess = function ($id, array $params = [], $ev = '') use ($f, $sessions) {
            if ($sessions) {
                $f->add($id, $params, $ev);
            } else {
                $f->add($id, $params, trim($ev . "\n" . Lang::ui('note_no_sessions')), 'info');
            }
        };

        if ($webCfg) {
            if ($on('display_errors')) {
                $f->add('php_display_errors');
            }
            if (!$on('log_errors')) {
                $f->add('php_log_errors');
            }
            if ($on('expose_php')) {
                $f->add('php_expose');
            }
            if (!$on('session.cookie_httponly')) {
                $sess('php_sess_httponly');
            }
            if (!$on('session.use_strict_mode')) {
                $sess('php_sess_strict');
            }
            if (trim($get('session.cookie_samesite')) === '') {
                $sess('php_sess_samesite');
            }
            if (!$on('session.cookie_secure') && !$cli && \FuryShield\Util::isHttps()) {
                $sess('php_sess_secure');
            }
            if (!$on('session.use_only_cookies') || $on('session.use_trans_sid')) {
                $sess('php_sess_url');
            }
            $sp = trim($get('session.save_path'));
            $spDir = $sp === '' ? sys_get_temp_dir() : preg_replace('/^.*;/', '', $sp);
            if ($get('session.save_handler') === 'files' && in_array(rtrim($spDir, '/'), ['/tmp', '/var/tmp'], true)) {
                $sess('php_sess_path', [], $spDir);
            }
            if ($on('display_startup_errors') && !$on('display_errors')) {
                $f->add('php_display_errors');
            }
            if (trim($get('memory_limit')) === '-1') {
                $f->add('php_memory_unlimited');
            }
            $gc = (int) $get('session.gc_maxlifetime');
            $cl = (int) $get('session.cookie_lifetime');
            if ($gc > 14 * 86400 || $cl > 30 * 86400) {
                $sess('php_sess_long', ['days' => (int) floor(max($gc, $cl) / 86400)]);
            }
            if ($on('session.upload_progress.enabled') && $pv && $sessions) {
                $f->add('php_upload_progress', ['date' => VulnDb::date()]);
            }
        }
        if ($on('allow_url_include')) {
            $f->add('php_url_include');
        }
        if ($on('allow_url_fopen')) {
            $f->add('php_url_fopen');
        }
        if ($on('enable_dl')) {
            $f->add('php_enable_dl');
        }
        $xdebug = $fpm ? (bool) @glob(dirname(explode(' + ', $fpm['source'])[0]) . '/conf.d/*xdebug*.ini') : extension_loaded('xdebug');
        if ($xdebug) {
            $f->add('php_xdebug');
        }
        $bytes = function ($v) {
            $v = trim((string) $v);
            $n = (float) $v;
            $u = strtolower(substr($v, -1));
            return $n * ($u === 'g' ? 1073741824 : ($u === 'm' ? 1048576 : ($u === 'k' ? 1024 : 1)));
        };
        if ($webCfg && ($bytes($get('post_max_size')) > 100 * 1048576 || trim($get('post_max_size')) === '0')) {
            $f->add('php_post_large', ['value' => $get('post_max_size')]);
        }
        if ($on('mysqli.allow_local_infile')) {
            $f->add('php_local_infile');
        }
        if (!$cli && ini_get('cgi.fix_pathinfo') === '1' && !empty($_SERVER['SERVER_SOFTWARE']) && stripos($_SERVER['SERVER_SOFTWARE'], 'nginx') !== false) {
            $f->add('php_fix_pathinfo');
        }

        $disabled = array_filter(array_map('trim', explode(',', $get('disable_functions'))));
        $danger = [];
        foreach (['exec', 'system', 'shell_exec', 'passthru', 'proc_open', 'popen'] as $fn) {
            if (($fpm || function_exists($fn)) && !in_array($fn, $disabled, true)) {
                $danger[] = $fn;
            }
        }
        if ($danger) {
            $f->add('php_danger_funcs', [], implode(', ', $danger));
        }
        if (trim($get('open_basedir')) === '') {
            $f->add('php_open_basedir');
        }

        if (count($f->items) === $before) {
            $f->add('php_config_ok');
        }
        if ($fpm) {
            $note = Lang::fmt(Lang::ui('note_php_ini'), ['source' => $fpm['source']]);
        } elseif ($cli) {
            $note = Lang::ui('note_php_cli');
        } else {
            $note = Lang::fmt(Lang::ui('note_php_ini'), ['source' => (string) php_ini_loaded_file() . ' (' . PHP_SAPI . ')']);
        }
        return ['status' => 'done', 'note' => $note];
    }

    /** Есть ли в коде сайта вызов session_start(). При сомнении (много файлов, нет доступа) считаем, что есть. */
    private static function usesSessions($root)
    {
        if ($root === '' || !@is_dir($root) || !@is_readable($root)) {
            return true;
        }
        $deadline = microtime(true) + 6;
        $seen = 0;
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
                function ($cur) {
                    return !($cur->isDir() && in_array($cur->getFilename(), ['node_modules', '.git', 'cache', 'storage', 'uploads'], true));
                }
            ), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);
            foreach ($it as $file) {
                if (!preg_match('~\.(php|phtml|inc)$~i', $file->getFilename())) {
                    continue;
                }
                if (++$seen > 8000 || microtime(true) > $deadline) {
                    return true;
                }
                $src = (string) @file_get_contents($file->getPathname(), false, null, 0, 400000);
                if (strpos($src, 'session_start') !== false || strpos($src, 'session_set_save_handler') !== false) {
                    return true;
                }
            }
        } catch (\Exception $e) {
            return true;
        }
        return $seen > 0 ? false : true;
    }
}
