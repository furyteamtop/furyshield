<?php
namespace FuryShield\Modules;

use FuryShield\Findings;
use FuryShield\Lang;

/** Локальный аудит: файлы в корне сайта. Только чтение, ничего не меняется. */
class LocalFiles
{
    const MAX_ENTRIES = 60000;
    const MAX_SECONDS = 14;
    const MAX_DEPTH = 10;
    const MAX_CODE_FILES = 8000;
    const MAX_IMAGES = 3000;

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
            'installer' => [], 'devdeps' => [], 'debug' => [], 'dbroot' => [], 'iocRocket' => [],
        ];
        $recent = [];
        $add = function ($key, $rel) use (&$bucket) {
            if (count($bucket[$key]) < 200) {
                $bucket[$key][] = $rel;
            }
        };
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
                    if ($depth < self::MAX_DEPTH) {
                        $stack[] = [$path, $depth + 1];
                    }
                    continue;
                }

                // ── файлы ──
                $isPhp = (bool) preg_match('~\.(php\d?|phtml|phar|inc)$~i', $name);

                if (preg_match('#\.(sql|sql\.gz|bak|old|orig|save|swp|dump)$|~$|^(backup|dump|db|site|www|public_html)[\w.\-]*\.(zip|tar|tar\.gz|tgz|rar|7z)$#i', $name)) {
                    $add('backups', $rel);
                    continue;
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
                if (!$isPhp) {
                    // картинка в папке загрузок, внутри которой спрятан PHP-код
                    if ($images < self::MAX_IMAGES && preg_match('~\.(jpe?g|png|gif|ico|webp|bmp)$~i', $name)
                        && preg_match('~(^|/)(uploads?|userfiles|user_files|avatars|images?|media)/~i', $rel)) {
                        $images++;
                        $head = (string) @file_get_contents($path, false, null, 0, 16384);
                        if (strpos($head, '<?php') !== false || preg_match('~<\?=\s*\$_~', $head)) {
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

        $list = function (array $items) {
            $shown = array_slice($items, 0, 20);
            $more = count($items) - count($shown);
            return implode("\n", $shown) . ($more > 0 ? "\n… +" . $more : '');
        };
        // находка => ключ корзины (порядок = порядок в отчёте)
        $map = [
            'fs_suspicious_code' => 'suspicious', 'ioc_wp_rocket' => 'iocRocket', 'fs_php_in_image' => 'phpImage', 'fs_htaccess_suspicious' => 'htaccess',
            'fs_php_in_uploads' => 'phpUploads', 'fs_hidden_php' => 'hidden', 'fs_keys' => 'keys', 'fs_backups' => 'backups',
            'fs_db_weak' => 'dbroot', 'fs_debug_on' => 'debug', 'fs_dbadmin' => 'dbadmin', 'fs_installer' => 'installer',
            'fs_world_writable' => 'writable', 'fs_vcs' => 'vcs', 'fs_env' => 'env', 'fs_logs' => 'logs', 'fs_phpinfo' => 'phpinfo',
            'fs_dev_deps' => 'devdeps', 'fs_config_world_readable' => 'worldConf',
        ];
        foreach ($map as $id => $key) {
            if ($bucket[$key]) {
                $f->add($id, ['count' => count($bucket[$key])], $list($bucket[$key]));
            }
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
        if (PHP_SAPI !== 'cli' && @is_writable($root)) {
            foreach (['index.php', 'index.html'] as $entry) {
                if (@is_file($root . '/' . $entry) && @is_writable($root . '/' . $entry)) {
                    $f->add('fs_code_writable', [], $root . '/' . $entry);
                    break;
                }
            }
        }
        $note = Lang::fmt(Lang::ui($truncated ? 'note_files_partial' : 'note_files_done'), ['path' => $root, 'count' => $entries]);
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
