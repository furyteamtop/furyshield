<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Http;
use FuryShield\Lang;
use FuryShield\Sys;

/** Локальный аудит: файлы в корне сайта. Только чтение, ничего не меняется. */
class LocalFiles
{
    const MAX_ENTRIES = 500000; // (1.3.2) основной предел — время: на больших серверах 60 000 объектов кончались за секунду
    const MAX_SECONDS = 14;
    const MAX_DEPTH = 10;
    const MAX_CODE_FILES = 8000;
    const MAX_IMAGES = 20000;

    public static function run(array $t, Findings $f)
    {
        $root = isset($t['root']) ? rtrim($t['root'], '/\\') : '';
        if ($root === '' || !@is_dir($root) || !@is_readable($root)) {
            return ['status' => 'skipped', 'note' => Lang::fmt(Lang::ui('note_files_noaccess'), ['path' => $root])];
        }
        $own = @realpath(FS_ROOT);
        $unix = DIRECTORY_SEPARATOR === '/';
        $deadline = microtime(true) + self::MAX_SECONDS;
        $now = time();

        // сигнатуры собираются по частям, чтобы антивирус хостинга не принял сам FuryShield за вредонос
        $ev = 'ev' . 'al';
        $b64 = 'base' . '64_dec' . 'ode';
        $sig = '~' . $ev . '\s*\(\s*(?:' . $b64 . '|gzinf' . 'late|gzuncom' . 'press|str_ro' . 't13)\s*\('
            . '|(?:' . $ev . '|ass' . 'ert|sys' . 'tem|passt' . 'hru|shell_ex' . 'ec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b'
            . '|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)'
            . '|c99sh' . 'ell|r57sh' . 'ell|Files' . 'Man|b37' . '4k|ws' . 'o_version~i';
        $htSig = '~auto_(?:prepend|append)_file|AddHandler\s+\S*php\S*\s+[^\n]*\.(?:jpe?g|png|gif|ico|txt|css)\b|AddType\s+application/x-httpd-php\S*\s+[^\n]*\.(?:jpe?g|png|gif|ico|txt|css)\b~i';

        $bucket = [
            'writable' => [], 'backups' => [], 'phpUploads' => [], 'suspicious' => [], 'phpinfo' => [], 'vcs' => [], 'env' => [],
            'keys' => [], 'logs' => [], 'worldConf' => [], 'hidden' => [], 'phpImage' => [], 'htaccess' => [], 'dbadmin' => [],
            'installer' => [], 'devdeps' => [], 'debug' => [], 'dbroot' => [], 'iocRocket' => [], 'dotfiles' => [], 'outside' => [],
        ];
        $recent = [];
        $total = [];   // полное число находок по корзинам (в списке хранится не больше 200)
        $bytes = [];   // суммарный размер
        // Корни сайтов из конфигурации веб-сервера: файл вне этих папок из интернета не открывается
        $roots = $unix ? Sys::webRoots() : [];
        $related = false;
        foreach ($roots as $r) {
            if ($r['root'] === $root || strpos($r['root'], $root . '/') === 0 || strpos($root, $r['root'] . '/') === 0) {
                $related = true;
            }
        }
        if (!$related) {
            $roots = []; // конфигурация не описывает проверяемую папку: считаем корнем сайта её саму
        }
        $webFacing = ['backups' => 1, 'env' => 1, 'logs' => 1, 'vcs' => 1, 'keys' => 1, 'phpinfo' => 1, 'dbadmin' => 1, 'installer' => 1, 'dotfiles' => 1, 'devdeps' => 1];
        $add = function ($key, $rel) use (&$bucket, &$total, &$bytes, $roots, $root, $webFacing) {
            $file = $root . preg_replace('~ — .*$~', '', rtrim($rel, '/'));
            if ($roots && isset($webFacing[$key]) && Sys::publicUrl($file) === null) {
                $key = 'outside';
            }
            $total[$key] = (isset($total[$key]) ? $total[$key] : 0) + 1;
            if ($key === 'backups' || $key === 'logs') {
                $bytes[$key] = (isset($bytes[$key]) ? $bytes[$key] : 0) + (int) @filesize($file);
            }
            if (count($bucket[$key]) < 200) {
                $bucket[$key][] = $rel;
            }
        };
        // от чьего имени работает сайт и куда этот пользователь может писать
        $web = $unix ? Sys::webUser() : null;
        $webDirs = 0;
        $allDirs = 0;
        $webSample = [];
        $dataDir = '~(^|/)(uploads?|cache|tmp|temp|sessions?|storage|logs?|backups?|userfiles|media|var|wp-content/upgrade)(/|$)~i';
        $entries = 0;
        $codeFiles = 0;
        $images = 0;
        $truncated = false;
        $stack = [[$root, 0]];

        while ($stack) {
            list($dir, $depth) = array_pop($stack);
            $dh = @opendir($dir);
            if (!$dh) {
                continue;
            }
            while (($name = readdir($dh)) !== false) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                if (++$entries > self::MAX_ENTRIES || microtime(true) > $deadline) {
                    $truncated = true;
                    break 2;
                }
                $path = $dir . DIRECTORY_SEPARATOR . $name;
                if (@is_link($path)) {
                    continue;
                }
                $rel = str_replace('\\', '/', substr($path, strlen($root)));
                $isDir = @is_dir($path);
                $lower = strtolower($name);
                $perms = $unix ? @fileperms($path) : false;

                if ($perms !== false && ($perms & 0002)) {
                    $add('writable', $rel . ($isDir ? '/' : ''));
                }

                // ── папки ──
                if ($isDir) {
                    if ($lower === '.git' || $lower === '.svn' || $lower === '.hg') {
                        $add('vcs', $rel . '/');
                        continue;
                    }
                    if ($lower === 'node_modules' || ($own && @realpath($path) === $own)) {
                        continue;
                    }
                    if (preg_match('~^(phpmyadmin|pma|myadmin|adminer)[\w.\-]*$~i', $name)) {
                        $add('dbadmin', $rel . '/');
                    }
                    if ($depth <= 1 && preg_match('~^(install|installation|setup)$~i', $name) && (@is_file($path . '/index.php') || @is_file($path . '/install.php'))) {
                        $add('installer', $rel . '/');
                    }
                    if ($lower === 'phpunit' && preg_match('~/vendor/phpunit/phpunit$~', $rel)) {
                        $add('devdeps', $rel . '/');
                    }
                    $allDirs++;
                    if ($web && !preg_match($dataDir, $rel) && Sys::canWrite($path, $web)) {
                        $webDirs++;
                        if (count($webSample) < 12 && $depth <= 2) {
                            $webSample[] = $rel . '/';
                        }
                    }
                    if ($depth < self::MAX_DEPTH) {
                        $stack[] = [$path, $depth + 1];
                    }
                    continue;
                }

                // ── файлы ──
                $isPhp = (bool) preg_match('~\.(php\d?|phtml|phar|inc)$~i', $name);

                // копии: name.bak, name.bak-20261208, name.bak.task2, name.zip.bak-deploy, name.old, name.orig-1 …
                if (preg_match('#\.(sql|sql\.gz|dump)$|\.(bak|backup)([._\-][^/]*)?$|\.(old|orig|save|swp|copy)([._\-]\d[^/]*)?$|~$|^(backup|dump|db|site|www|public_html)[\w.\-]*\.(zip|tar|tar\.gz|tgz|rar|7z)$#i', $name)) {
                    $add('backups', $rel);
                    if (!$isPhp) {
                        continue;
                    }
                }
                if ($lower === '.env' || strncmp($lower, '.env.', 5) === 0) {
                    if ($lower !== '.env.example' && $lower !== '.env.dist') {
                        $add('env', $rel);
                        self::inspectEnv($path, $rel, $add);
                        if ($perms !== false && ($perms & 0004)) {
                            $add('worldConf', $rel);
                        }
                    }
                    continue;
                }
                if (preg_match('~\.(p12|pfx|ppk|kdbx|jks|keystore)$|^id_(rsa|dsa|ecdsa|ed25519)$|^\.(htpasswd|git-credentials|npmrc|pgpass|my\.cnf|netrc)$~i', $name)) {
                    $add('keys', $rel);
                    continue;
                }
                if (preg_match('~\.(pem|key)$~i', $name)) {
                    $head = (string) @file_get_contents($path, false, null, 0, 4096);
                    if (strpos($head, 'PRIVATE KEY') !== false) {
                        $add('keys', $rel);
                    }
                    continue;
                }
                if (preg_match('~\.log$|^error_log$~i', $name)) {
                    $add('logs', $rel);
                    continue;
                }
                if ($lower === '.htaccess' || $lower === '.user.ini') {
                    $conf = (string) @file_get_contents($path, false, null, 0, 200000);
                    if ($conf !== '' && preg_match($htSig, $conf, $hm)) {
                        $add('htaccess', $rel . ' — ' . trim(substr(preg_replace('/\s+/', ' ', $hm[0]), 0, 90)));
                    }
                    continue;
                }
                // скрытые служебные файлы (расписания, журналы, заметки), которые веб-сервер может отдавать
                if ($lower[0] === '.' && !$isPhp && !preg_match('~^\.(htaccess|user\.ini|gitignore|gitkeep|gitattributes|gitmodules|editorconfig|nojekyll|ds_store|keep|npmignore|eslintrc.*|prettierrc.*|babelrc|browserslistrc|stylelintrc.*|dockerignore|htpasswd)$~i', $name)) {
                    $add('dotfiles', $rel);
                }
                if (!$isPhp) {
                    // картинка, внутри которой спрятан PHP-код. Смотрим любые папки (загрузки бывают в assets/, quiz/ и т.п.)
                    // и оба конца файла: код часто дописывают в хвост настоящей картинки
                    if ($images < self::MAX_IMAGES && preg_match('~\.(jpe?g|png|gif|ico|webp|bmp)$~i', $name)) {
                        $images++;
                        $sz = (int) @filesize($path);
                        $head = (string) @file_get_contents($path, false, null, 0, 16384);
                        if ($sz > 32768) {
                            $head .= "\n" . (string) @file_get_contents($path, false, null, $sz - 16384, 16384);
                        }
                        if (preg_match('~<\?php[\s(]|<\?=\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)~i', $head)) {
                            $add('phpImage', $rel);
                        }
                    }
                    continue;
                }

                // ── PHP-файлы ──
                if ($lower[0] === '.') {
                    $add('hidden', $rel);
                }
                if (preg_match('~(^|/)(uploads?|userfiles|user_files|avatars)/~i', $rel)) {
                    $add('phpUploads', $rel);
                }
                if (preg_match('~^adminer[\w.\-]*\.php$~i', $name)) {
                    $add('dbadmin', $rel);
                }
                if ($depth === 0 && preg_match('~^(install|setup|installer)\.php$~i', $name)) {
                    $add('installer', $rel);
                }
                if (preg_match('~^wp-media-.*\.php$~i', $name) && strpos($rel, '/wp-content/') !== false) {
                    $add('iocRocket', $rel);
                }
                if ($perms !== false && ($perms & 0004) && in_array($lower, ['wp-config.php', 'configuration.php', 'settings.php', 'dbconn.php', '.settings.php', 'database.php'], true)) {
                    $add('worldConf', $rel);
                }
                $mtime = @filemtime($path);
                if ($mtime && $mtime > $now - 3 * 86400 && count($recent) < 400) {
                    $recent[$rel] = $mtime;
                }
                if ($lower === 'wp-config.php' && $depth <= 2) {
                    self::inspectWpConfig($path, $rel, $add);
                }
                if ($codeFiles < self::MAX_CODE_FILES) {
                    $size = @filesize($path);
                    if ($size !== false && $size > 0 && $size < 1500000) {
                        $codeFiles++;
                        $code = @file_get_contents($path);
                        if ($code !== false) {
                            if (preg_match($sig, $code)) {
                                $add('suspicious', $rel);
                            } elseif ($size < 400 && preg_match('~^\s*<\?(?:php)?\s*phpinfo\s*\(\s*\)\s*;?\s*(\?>)?\s*$~i', $code)) {
                                $add('phpinfo', $rel);
                            }
                        }
                    }
                }
            }
            closedir($dh);
        }

        $size = function ($n) {
            return $n >= 1073741824 ? round($n / 1073741824, 1) . ' ГБ' : ($n >= 1048576 ? round($n / 1048576, 1) . ' МБ' : max(1, (int) round($n / 1024)) . ' КБ');
        };
        $list = function (array $items, $all = null) {
            $shown = array_slice($items, 0, 20);
            $more = ($all === null ? count($items) : $all) - count($shown);
            return implode("\n", $shown) . ($more > 0 ? "\n… +" . $more : '');
        };

        // ── открываются ли найденные файлы из интернета: запрашиваем их у собственного сайта ──
        $open = [];      // корзина => [адреса, которые отдаются]
        $closed = [];    // корзина => число проверенных и закрытых
        $checked = 0;
        $checkNote = '';
        if ($roots && function_exists('curl_init')) {
            $reqs = [];
            $base = [];
            foreach (['env', 'keys', 'backups', 'vcs', 'dotfiles', 'logs', 'phpinfo'] as $key) {
                $n = 0;
                foreach ($bucket[$key] as $rel) {
                    if (count($reqs) >= 90 || ++$n > ($key === 'backups' ? 40 : 15)) {
                        break;
                    }
                    $file = $root . rtrim($rel, '/') . ($key === 'vcs' ? '/HEAD' : '');
                    $pub = Sys::publicUrl($file);
                    if (!$pub || !$pub['url']) {
                        continue;
                    }
                    $origin = preg_replace('~^(https?://[^/]+).*$~', '$1', $pub['url']);
                    $base[$origin] = true;
                    $reqs[$key . '|' . $rel] = [$pub['url'], $key === 'phpinfo' ? ['timeout' => 5, 'max_body' => 20000] : ['timeout' => 5, 'max_body' => 400, 'range' => '0-399']];
                }
            }
            if ($reqs) {
                $rnd = substr(md5(uniqid('', true)), 0, 12);
                foreach (array_keys($base) as $origin) {
                    $reqs['base|' . $origin] = [$origin . '/fs-' . $rnd . '.bak', ['timeout' => 5, 'max_body' => 400]];
                }
                $res = Http::multi($reqs, 8);
                $soft = [];
                foreach ($res as $k => $r) {
                    if (strncmp($k, 'base|', 5) === 0 && ($r['error'] || in_array($r['status'], [200, 206], true))) {
                        $soft[substr($k, 5)] = $r['error'] ? 'error' : 'soft';
                    }
                }
                foreach ($res as $k => $r) {
                    if (strncmp($k, 'base|', 5) === 0) {
                        continue;
                    }
                    list($key, $rel) = explode('|', $k, 2);
                    $origin = preg_replace('~^(https?://[^/]+).*$~', '$1', $reqs[$k][0]);
                    if (isset($soft[$origin]) || $r['error']) {
                        continue; // сайт недоступен с самого сервера или отвечает «200» на любой адрес
                    }
                    $checked++;
                    $isOpen = $key === 'phpinfo'
                        ? ($r['status'] === 200 && (bool) preg_match('~phpinfo\(\)|PHP Version~', $r['body']))
                        : (in_array($r['status'], [200, 206], true) && $r['body'] !== '' && !preg_match('~^\s*(<!DOCTYPE|<html)~i', $r['body']));
                    if ($isOpen) {
                        $open[$key][] = $reqs[$k][0];
                    } else {
                        $closed[$key] = (isset($closed[$key]) ? $closed[$key] : 0) + 1;
                    }
                }
                if (!$checked) {
                    $checkNote = Lang::ui('note_files_nohttp');
                }
            }
        }
        if ($open) {
            $urls = [];
            foreach ($open as $key => $list2) {
                $urls = array_merge($urls, $list2);
            }
            $serious = isset($open['env']) || isset($open['keys']) || isset($open['backups']) || isset($open['vcs']);
            $f->add('fs_public_confirmed', ['count' => count($urls)], $list($urls), $serious ? 'critical' : 'medium');
        }

        // находка => ключ корзины (порядок = порядок в отчёте)
        $map = [
            'fs_suspicious_code' => 'suspicious', 'ioc_wp_rocket' => 'iocRocket', 'fs_php_in_image' => 'phpImage', 'fs_htaccess_suspicious' => 'htaccess',
            'fs_php_in_uploads' => 'phpUploads', 'fs_hidden_php' => 'hidden', 'fs_keys' => 'keys', 'fs_backups' => 'backups',
            'fs_db_weak' => 'dbroot', 'fs_debug_on' => 'debug', 'fs_dbadmin' => 'dbadmin', 'fs_installer' => 'installer',
            'fs_world_writable' => 'writable', 'fs_vcs' => 'vcs', 'fs_env' => 'env', 'fs_logs' => 'logs', 'fs_hidden_files' => 'dotfiles', 'fs_phpinfo' => 'phpinfo',
            'fs_dev_deps' => 'devdeps', 'fs_config_world_readable' => 'worldConf', 'fs_outside_webroot' => 'outside',
        ];
        foreach ($map as $id => $key) {
            if (!$bucket[$key]) {
                continue;
            }
            $count = isset($total[$key]) ? $total[$key] : count($bucket[$key]);
            $ev = $list($bucket[$key], $count);
            if (isset($bytes[$key]) && $bytes[$key] > 0) {
                $ev = Lang::fmt(Lang::ui('ev_total_size'), ['size' => $size($bytes[$key])]) . "\n" . $ev;
            }
            $sev = null;
            // все файлы этой группы проверены запросом к сайту и не отдаются — риск ниже
            $nOpen = isset($open[$key]) ? count($open[$key]) : 0;
            $nClosed = isset($closed[$key]) ? $closed[$key] : 0;
            if ($nOpen + $nClosed > 0) {
                if ($nOpen === 0 && $nClosed >= $count) {
                    $sev = 'low';
                    $ev = Lang::ui('ev_http_closed_all') . "\n" . $ev;
                } else {
                    $ev = Lang::fmt(Lang::ui('ev_http_checked'), ['checked' => $nOpen + $nClosed, 'open' => $nOpen]) . "\n" . $ev;
                }
            }
            $f->add($id, ['count' => $count], $ev, $sev);
        }
        // может ли процесс сайта переписать код
        if ($web && $web['uid'] !== 0 && ($webDirs > 0 || Sys::canWrite($root, $web))) {
            $rootToo = Sys::canWrite($root, $web);
            $f->add('fs_code_writable', ['user' => $web['name'], 'count' => $webDirs + ($rootToo ? 1 : 0), 'total' => $allDirs + 1],
                Lang::fmt(Lang::ui('ev_web_user'), ['user' => $web['name'], 'source' => $web['source']]) . "\n" . implode("\n", array_merge($rootToo ? ['/'] : [], $webSample)),
                @fileowner($root) === $web['uid'] ? 'low' : 'medium');
        }
        if (!$f->items) {
            $f->add('fs_clean');
        }
        if ($recent) {
            arsort($recent);
            $lines = [];
            foreach (array_slice($recent, 0, 15, true) as $rel => $mt) {
                $lines[] = date('d.m.Y H:i', $mt) . '  ' . $rel;
            }
            $f->add('fs_recent_changes', ['count' => count($recent)], implode("\n", $lines));
        }
        $note = Lang::fmt(Lang::ui($truncated ? 'note_files_partial' : 'note_files_done'), ['path' => $root, 'count' => $entries]);
        if ($roots) {
            $names = [];
            foreach ($roots as $r) {
                $names[] = $r['root'] . ($r['names'] ? ' (' . implode(', ', array_slice($r['names'], 0, 3)) . ')' : '');
            }
            $note .= ' ' . Lang::fmt(Lang::ui('note_files_roots'), ['roots' => implode('; ', array_slice(array_unique($names), 0, 8))]);
        }
        if ($checkNote !== '') {
            $note .= ' ' . $checkNote;
        } elseif ($checked) {
            $note .= ' ' . Lang::fmt(Lang::ui('note_files_http'), ['count' => $checked]);
        }
        return ['status' => 'done', 'note' => $note];
    }

    /** .env: режим отладки и слабые доступы к базе. Значения в отчёт не попадают. */
    private static function inspectEnv($path, $rel, $add)
    {
        $txt = (string) @file_get_contents($path, false, null, 0, 100000);
        if ($txt === '') {
            return;
        }
        if (preg_match('~^\s*APP_DEBUG\s*=\s*["\']?(true|1)\b~mi', $txt)) {
            $add('debug', $rel . ' — APP_DEBUG=true');
        }
        if (preg_match('~^\s*DB_USER(?:NAME)?\s*=\s*["\']?root["\']?\s*$~mi', $txt)) {
            $add('dbroot', $rel . ' — DB user: root');
        }
        if (preg_match('~^\s*DB_HOST\s*=\s*\S~mi', $txt) && preg_match('~^\s*DB_PASS(?:WORD)?\s*=\s*(?:""|\'\')?\s*$~mi', $txt)) {
            $add('dbroot', $rel . ' — DB password: empty');
        }
    }

    private static function inspectWpConfig($path, $rel, $add)
    {
        $txt = (string) @file_get_contents($path, false, null, 0, 100000);
        if ($txt === '') {
            return;
        }
        $txt = preg_replace('~/\*.*?\*/|^\s*(?://|#)[^\n]*$~ms', '', $txt);
        if (preg_match('~define\s*\(\s*[\'"]WP_DEBUG[\'"]\s*,\s*true\s*\)~i', $txt)
            && !preg_match('~define\s*\(\s*[\'"]WP_DEBUG_DISPLAY[\'"]\s*,\s*false\s*\)~i', $txt)) {
            $add('debug', $rel . ' — WP_DEBUG=true');
        }
        if (preg_match('~define\s*\(\s*[\'"]DB_USER[\'"]\s*,\s*[\'"]root[\'"]\s*\)~i', $txt)) {
            $add('dbroot', $rel . ' — DB user: root');
        }
        if (preg_match('~define\s*\(\s*[\'"]DB_PASSWORD[\'"]\s*,\s*[\'"]{2}\s*\)~i', $txt)) {
            $add('dbroot', $rel . ' — DB password: empty');
        }
    }
}
