<?php
namespace FuryShield;

/**
 * Сведения о сервере, общие для модулей локального аудита: пользователь веб-сервера,
 * корни сайтов из конфигурации nginx и Apache, настройки PHP-FPM. Только чтение файлов.
 */
class Sys
{
    private static $cache = [];

    // дистрибутив => [версия => дата окончания поддержки]
    private static $osEol = [
        'ubuntu' => ['14.04' => '2019-04-30', '16.04' => '2021-04-30', '18.04' => '2023-05-31', '20.04' => '2025-05-31', '22.04' => '2027-06-30', '24.04' => '2029-06-30'],
        'debian' => ['8' => '2020-06-30', '9' => '2022-06-30', '10' => '2024-06-30', '11' => '2026-08-31', '12' => '2028-06-30', '13' => '2030-06-30'],
        'centos' => ['6' => '2020-11-30', '7' => '2024-06-30', '8' => '2021-12-31'],
        'almalinux' => ['8' => '2029-05-31', '9' => '2032-05-31'],
        'rocky' => ['8' => '2029-05-31', '9' => '2032-05-31'],
        'rhel' => ['7' => '2024-06-30', '8' => '2029-05-31', '9' => '2032-05-31'],
    ];

    public static function osRelease()
    {
        if (!isset(self::$cache['os'])) {
            $out = [];
            foreach ((array) @file('/etc/os-release', FILE_IGNORE_NEW_LINES) as $line) {
                if (preg_match('/^([A-Z_]+)=(.*)$/', (string) $line, $m)) {
                    $out[$m[1]] = trim($m[2], "\"'");
                }
            }
            self::$cache['os'] = $out;
        }
        return self::$cache['os'];
    }

    /** ['name' => название системы, 'end' => timestamp окончания поддержки] или null, если система неизвестна. */
    public static function osSupport()
    {
        $rel = self::osRelease();
        $id = isset($rel['ID']) ? strtolower($rel['ID']) : '';
        $ver = isset($rel['VERSION_ID']) ? $rel['VERSION_ID'] : '';
        if (!isset(self::$osEol[$id]) || $ver === '') {
            return null;
        }
        $key = $id === 'ubuntu' ? $ver : explode('.', $ver)[0];
        if (!isset(self::$osEol[$id][$key])) {
            return null;
        }
        return ['name' => isset($rel['PRETTY_NAME']) ? $rel['PRETTY_NAME'] : $id . ' ' . $ver, 'end' => strtotime(self::$osEol[$id][$key])];
    }

    /** PHP установлен из пакетов дистрибутива (исправления приходят без смены номера версии). */
    public static function phpFromDistro()
    {
        if (preg_match('/ubuntu|deb|\.el\d|alpine/i', PHP_VERSION . (defined('PHP_EXTRA_VERSION') ? PHP_EXTRA_VERSION : ''))) {
            return true;
        }
        $ini = (string) php_ini_loaded_file();
        foreach (['/etc/php/', '/etc/php.d', '/etc/php.ini'] as $pfx) {
            if (strpos($ini, $pfx) === 0) {
                return true;
            }
        }
        return strpos((string) PHP_BINARY, '/usr/bin/') === 0 || strpos((string) PHP_BINARY, '/usr/sbin/') === 0;
    }

    // ───────────────────────── пользователь веб-сервера ─────────────────────────

    /**
     * От чьего имени выполняется код сайта.
     * Возвращает ['name', 'uid', 'gids' => [...], 'source'] или null.
     */
    public static function webUser()
    {
        if (array_key_exists('webuser', self::$cache)) {
            return self::$cache['webuser'];
        }
        $found = null;
        if (PHP_SAPI !== 'cli' && function_exists('posix_geteuid')) {
            $found = self::userById(posix_geteuid(), 'текущий процесс PHP');
        }
        // рабочие процессы PHP-FPM, затем веб-сервера
        if (!$found) {
            $byKind = [];
            $n = 0;
            foreach ((array) @scandir('/proc') as $pid) {
                if (!ctype_digit((string) $pid) || ++$n > 4000) {
                    continue;
                }
                $cmd = str_replace("\0", ' ', (string) @file_get_contents('/proc/' . $pid . '/cmdline'));
                if ($cmd === '') {
                    continue;
                }
                $kind = null;
                if (preg_match('~^php-fpm: pool ~', $cmd)) {
                    $kind = 0;
                } elseif (preg_match('~^nginx: worker~', $cmd)) {
                    $kind = 2;
                } elseif (preg_match('~^(/usr/s?bin/)?(apache2|httpd)\b~', $cmd)) {
                    $kind = 1;
                }
                if ($kind === null) {
                    continue;
                }
                $uid = @fileowner('/proc/' . $pid);
                if ($uid === false || $uid === 0) {
                    continue;
                }
                if (!isset($byKind[$kind])) {
                    $byKind[$kind] = [$uid, trim(explode(' ', $cmd . ' ')[0] === 'php-fpm:' ? 'процесс PHP-FPM' : ($kind === 2 ? 'процесс nginx' : 'процесс Apache'))];
                }
            }
            ksort($byKind);
            if ($byKind) {
                $first = reset($byKind);
                $found = self::userById($first[0], $first[1]);
            }
        }
        // конфигурация пулов PHP-FPM
        if (!$found) {
            foreach (array_merge((array) @glob('/etc/php/*/fpm/pool.d/*.conf'), (array) @glob('/etc/php-fpm.d/*.conf')) as $file) {
                if (preg_match('~^\s*user\s*=\s*([\w\-.]+)~m', (string) @file_get_contents($file), $m)) {
                    $found = self::userByName($m[1], basename($file));
                    if ($found) {
                        break;
                    }
                }
            }
        }
        if (!$found) {
            foreach (['www-data', 'nginx', 'apache', 'httpd'] as $name) {
                if ($found = self::userByName($name, '/etc/passwd')) {
                    break;
                }
            }
        }
        return self::$cache['webuser'] = $found;
    }

    private static function passwd()
    {
        if (!isset(self::$cache['passwd'])) {
            $rows = [];
            foreach ((array) @file('/etc/passwd', FILE_IGNORE_NEW_LINES) as $line) {
                $p = explode(':', (string) $line);
                if (count($p) >= 7) {
                    $rows[] = ['name' => $p[0], 'uid' => (int) $p[2], 'gid' => (int) $p[3], 'home' => $p[5], 'shell' => $p[6]];
                }
            }
            self::$cache['passwd'] = $rows;
        }
        return self::$cache['passwd'];
    }

    /** Группы: имя => ['gid' => …, 'members' => [...]]. */
    public static function groups()
    {
        if (!isset(self::$cache['groups'])) {
            $rows = [];
            foreach ((array) @file('/etc/group', FILE_IGNORE_NEW_LINES) as $line) {
                $p = explode(':', (string) $line);
                if (count($p) >= 4) {
                    $rows[$p[0]] = ['gid' => (int) $p[2], 'members' => array_values(array_filter(array_map('trim', explode(',', $p[3]))))];
                }
            }
            self::$cache['groups'] = $rows;
        }
        return self::$cache['groups'];
    }

    public static function users()
    {
        return self::passwd();
    }

    private static function userByName($name, $source)
    {
        foreach (self::passwd() as $u) {
            if ($u['name'] === $name) {
                return self::withGroups($u, $source);
            }
        }
        return null;
    }

    private static function userById($uid, $source)
    {
        foreach (self::passwd() as $u) {
            if ($u['uid'] === (int) $uid) {
                return self::withGroups($u, $source);
            }
        }
        return ['name' => '#' . $uid, 'uid' => (int) $uid, 'gids' => [], 'source' => $source];
    }

    private static function withGroups(array $u, $source)
    {
        $gids = [$u['gid']];
        foreach (self::groups() as $g) {
            if (in_array($u['name'], $g['members'], true)) {
                $gids[] = $g['gid'];
            }
        }
        return ['name' => $u['name'], 'uid' => $u['uid'], 'gids' => array_values(array_unique($gids)), 'source' => $source];
    }

    /** Может ли пользователь изменить файл или создать файл в папке (по правам доступа, без ACL). */
    public static function canWrite($path, array $who)
    {
        $st = @stat($path);
        if (!$st) {
            return false;
        }
        if ($who['uid'] === 0) {
            return true;
        }
        $mode = $st['mode'];
        if ($st['uid'] === $who['uid']) {
            return (bool) ($mode & 0200);
        }
        if (in_array($st['gid'], $who['gids'], true)) {
            return (bool) ($mode & 0020);
        }
        return (bool) ($mode & 0002);
    }

    // ───────────────────────── корни сайтов ─────────────────────────

    /**
     * Сайты из конфигурации nginx и Apache.
     * Возвращает список ['root' => папка, 'names' => [домены], 'ssl' => bool, 'server' => 'nginx'|'apache'].
     */
    public static function webRoots()
    {
        if (isset(self::$cache['roots'])) {
            return self::$cache['roots'];
        }
        $out = [];
        // nginx
        $files = array_merge(
            (array) @glob('/etc/nginx/sites-enabled/*'),
            (array) @glob('/etc/nginx/conf.d/*.conf'),
            (array) @glob('/etc/nginx/vhosts/*/*.conf'),
            ['/etc/nginx/nginx.conf']
        );
        foreach ($files as $file) {
            $txt = @is_file($file) ? (string) @file_get_contents($file, false, null, 0, 400000) : '';
            if ($txt === '') {
                continue;
            }
            $txt = preg_replace('~#[^\n]*~', '', $txt);
            foreach (self::blocks($txt, 'server') as $block) {
                // корень сервера — директива root вне вложенных блоков location
                $top = self::stripNested($block);
                $names = [];
                if (preg_match_all('~\bserver_name\s+([^;]+);~', $top, $m)) {
                    foreach ($m[1] as $list) {
                        foreach (preg_split('~\s+~', trim($list)) as $n) {
                            if ($n !== '' && $n !== '_' && strpos($n, '~') === false && strpos($n, '$') === false) {
                                $names[] = ltrim(str_replace('*.', '', $n), '.');
                            }
                        }
                    }
                }
                $ssl = (bool) preg_match('~\blisten\s+[^;]*\b(443|ssl)\b~', $top);
                $port = 0;
                if (preg_match_all('~\blisten\s+(?:[\d.]+:|\[[^\]]*\]:)?(\d+)~', $top, $pm)) {
                    $port = (int) (in_array('443', $pm[1], true) ? 443 : $pm[1][0]);
                }
                if (preg_match('~\b(return\s+30[1278]\b)~', $top) && !preg_match('~\broot\s~', $top)) {
                    continue; // блок только для переадресации
                }
                $roots = [];
                if (preg_match('~\broot\s+([^;]+);~', $top, $m)) {
                    $roots[''] = trim($m[1], " \t\"'");
                }
                // root и alias внутри location
                if (preg_match_all('#\blocation\s+(?:[=^~*]+\s+)?(\S+)\s*\{([^{}]*)\}#', $block, $lm, PREG_SET_ORDER)) {
                    foreach ($lm as $l) {
                        if ($l[1][0] !== '/') {
                            continue;
                        }
                        if (preg_match('~\balias\s+([^;]+);~', $l[2], $m)) {
                            $roots[rtrim($l[1], '/')] = rtrim(trim($m[1], " \t\"'"), '/');
                        } elseif (preg_match('~\broot\s+([^;]+);~', $l[2], $m)) {
                            $roots['root:' . $l[1]] = trim($m[1], " \t\"'");
                        }
                    }
                }
                foreach ($roots as $prefix => $dir) {
                    if ($dir === '' || $dir[0] !== '/' || strpos($dir, '$') !== false) {
                        continue;
                    }
                    $out[] = [
                        'root' => rtrim($dir, '/'), 'names' => array_values(array_unique($names)), 'ssl' => $ssl, 'port' => $port, 'server' => 'nginx',
                        'prefix' => strncmp((string) $prefix, 'root:', 5) === 0 ? '' : (string) $prefix,
                    ];
                }
            }
        }
        // Apache
        $files = array_merge(
            (array) @glob('/etc/apache2/sites-enabled/*.conf'),
            (array) @glob('/etc/httpd/conf.d/*.conf'),
            (array) @glob('/etc/httpd/conf/httpd.conf')
        );
        foreach ($files as $file) {
            $txt = (string) @file_get_contents($file, false, null, 0, 400000);
            $txt = preg_replace('~^\s*#[^\n]*~m', '', $txt);
            $chunks = preg_match_all('~<VirtualHost\b([^>]*)>(.*?)</VirtualHost>~is', $txt, $vm, PREG_SET_ORDER) ? $vm : [[0, '', $txt]];
            foreach ($chunks as $v) {
                if (!preg_match('~^\s*DocumentRoot\s+"?([^"\s]+)"?~mi', $v[2], $m)) {
                    continue;
                }
                $names = [];
                if (preg_match_all('~^\s*Server(?:Name|Alias)\s+(.+)$~mi', $v[2], $nm)) {
                    foreach ($nm[1] as $list) {
                        foreach (preg_split('~\s+~', trim($list)) as $n) {
                            $names[] = ltrim(str_replace('*.', '', $n), '.');
                        }
                    }
                }
                $out[] = [
                    'root' => rtrim($m[1], '/'), 'names' => array_values(array_unique($names)),
                    'ssl' => strpos($v[1], '443') !== false || stripos($v[2], 'SSLEngine on') !== false, 'server' => 'apache', 'prefix' => '', 'port' => 0,
                ];
            }
        }
        // убираем повторы (один сайт на 80 и 443 порту)
        $uniq = [];
        foreach ($out as $r) {
            $k = $r['root'] . '|' . $r['prefix'];
            if (!isset($uniq[$k])) {
                $uniq[$k] = $r;
            } else {
                $uniq[$k]['names'] = array_values(array_unique(array_merge($uniq[$k]['names'], $r['names'])));
                $uniq[$k]['ssl'] = $uniq[$k]['ssl'] || $r['ssl'];
            }
        }
        return self::$cache['roots'] = array_values($uniq);
    }

    /** Содержимое блоков вида «name { ... }» с учётом вложенности. */
    private static function blocks($txt, $name)
    {
        $out = [];
        $off = 0;
        while (preg_match('~(?<![\w_])' . $name . '\s*\{~', $txt, $m, PREG_OFFSET_CAPTURE, $off)) {
            $start = $m[0][1] + strlen($m[0][0]);
            $depth = 1;
            $len = strlen($txt);
            for ($i = $start; $i < $len && $depth > 0; $i++) {
                if ($txt[$i] === '{') {
                    $depth++;
                } elseif ($txt[$i] === '}') {
                    $depth--;
                }
            }
            $out[] = substr($txt, $start, $i - $start - 1);
            $off = $i;
        }
        return $out;
    }

    /** Текст блока без вложенных блоков. */
    private static function stripNested($block)
    {
        $out = '';
        $depth = 0;
        $len = strlen($block);
        for ($i = 0; $i < $len; $i++) {
            $c = $block[$i];
            if ($c === '{') {
                $depth++;
            } elseif ($c === '}') {
                $depth--;
            } elseif ($depth === 0) {
                $out .= $c;
            }
        }
        return $out;
    }

    /**
     * Какой сайт раздаёт этот файл: ['url' => адрес файла, 'root' => корень] или null,
     * если файл лежит вне папок, которые раздаёт веб-сервер.
     */
    public static function publicUrl($file)
    {
        $best = null;
        foreach (self::webRoots() as $r) {
            if ($file !== $r['root'] && strpos($file, $r['root'] . '/') !== 0) {
                continue;
            }
            if ($best === null || strlen($r['root']) > strlen($best['root'])) {
                $best = $r;
            }
        }
        if (!$best) {
            return null;
        }
        $rel = (string) substr($file, strlen($best['root']));
        $name = isset($best['names'][0]) ? $best['names'][0] : null;
        $path = implode('/', array_map('rawurlencode', explode('/', $best['prefix'] . $rel)));
        $port = !empty($best['port']) && !in_array($best['port'], [80, 443], true) ? ':' . $best['port'] : '';
        return ['url' => $name ? ($best['ssl'] ? 'https://' : 'http://') . $name . $port . $path : null, 'root' => $best['root'], 'names' => $best['names']];
    }

    // ───────────────────────── настройки PHP-FPM ─────────────────────────

    /**
     * Настройки PHP, действующие для сайта. Из командной строки читается конфигурация PHP-FPM
     * (php.ini, conf.d и php_admin_value пулов), а не консольного PHP.
     * Возвращает ['source' => описание, 'values' => [имя => значение]] или null (тогда используется ini_get).
     */
    public static function fpmIni()
    {
        if (array_key_exists('fpm', self::$cache)) {
            return self::$cache['fpm'];
        }
        self::$cache['fpm'] = null;
        if (PHP_SAPI !== 'cli') {
            return null;
        }
        $branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $cands = [
            ['/etc/php/' . $branch . '/fpm/php.ini', '/etc/php/' . $branch . '/fpm/conf.d', '/etc/php/' . $branch . '/fpm/pool.d'],
            ['/etc/php/' . $branch . '/apache2/php.ini', '/etc/php/' . $branch . '/apache2/conf.d', null],
        ];
        foreach ((array) @glob('/etc/php/*/fpm/php.ini') as $other) {
            $d = dirname($other);
            $cands[] = [$other, $d . '/conf.d', $d . '/pool.d'];
        }
        if (@is_file('/etc/php-fpm.conf') && @is_file('/etc/php.ini')) {
            $cands[] = ['/etc/php.ini', '/etc/php.d', '/etc/php-fpm.d'];
        }
        foreach ($cands as $c) {
            if (!@is_readable($c[0])) {
                continue;
            }
            $vals = self::iniFile($c[0]);
            if ($vals === null) {
                continue;
            }
            foreach ((array) @glob($c[1] . '/*.ini') as $extra) {
                $vals = array_merge($vals, (array) self::iniFile($extra));
            }
            $pools = [];
            if ($c[2]) {
                foreach ((array) @glob($c[2] . '/*.conf') as $pool) {
                    $txt = (string) @file_get_contents($pool);
                    if (preg_match_all('~^\s*php_(?:admin_)?(value|flag)\[([\w.]+)\]\s*=\s*(.*)$~m', $txt, $pm, PREG_SET_ORDER)) {
                        foreach ($pm as $row) {
                            $vals[$row[2]] = trim($row[3], " \t\"'");
                        }
                        $pools[] = basename($pool);
                    }
                }
            }
            return self::$cache['fpm'] = ['source' => $c[0] . ($pools ? ' + ' . implode(', ', $pools) : ''), 'values' => $vals];
        }
        return null;
    }

    private static function iniFile($file)
    {
        $out = [];
        $lines = @file($file, FILE_IGNORE_NEW_LINES);
        if ($lines === false) {
            return null;
        }
        foreach ($lines as $line) {
            if (preg_match('~^\s*([\w.]+)\s*=\s*(.*?)\s*(?:;.*)?$~', (string) $line, $m)) {
                $out[$m[1]] = trim($m[2], "\"'");
            }
        }
        return $out;
    }
}
